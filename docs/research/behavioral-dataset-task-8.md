# Task 8.0 behavioral dataset foundation

## Decision and architecture

The Pilot follows this flow:

```text
scenario config -> hierarchical deterministic simulation -> Authentication Event v2
-> production AuthenticationFeatureProcessor -> offline event-time state adapter
-> raw archive + processed five-minute grids -> integrity/provenance/fingerprint
```

This is offline tooling, not a seventh runtime service. It trains no model. The
Pilot is generator-development data and is excluded from the future frozen
Dataset v1.

## Feature Service acceleration audit

Feature formulas, the open-lower five-minute window, distinct counts,
transition semantics, and deterministic snapshot IDs are event-time based. The
Kafka adapter calls the processor without a logical processing time, so its
stale/future checks use wall time. Redis prunes sorted sets by event score, but
key expiry is also wall-clock based. Rapid publication of a fixed seven-day
history would therefore mix two clocks and reject historical events.

The offline adapter implements the existing `AuthenticationStateStore` protocol
and is passed to the unchanged production processor. It prunes ordered input by
event time and has no wall-clock TTL. Runtime Redis/Kafka behavior is unchanged.
Representative HTTP scenarios are then replayed as their captured canonical
events and compared through the live Feature Service.

## Why these decisions were made

- Dataset before model separates simulator, feature, leakage, and model errors.
- The canonical processor avoids a second implementation of feature formulas.
- The offline adapter permits fixed historical time without sleeps.
- Real HTTP parity checks the contract boundary without putting the full Pilot
  through timing-sensitive infrastructure.
- Episodes preserve failure/retry/success coherence; rows are not independent.
- Hierarchical hashes limit random-change blast radius by tenant, user, and day.
- Parquet preserves types; immutable JSONL retains canonical raw provenance.
- Pilot artifacts remain ignored because Pilot-informed tuning contaminates
  them for final benchmark claims.

Rejected alternatives were a public IDS CSV as the only source, direct feature
calculation in dataset code, all-data-through-HTTP, independent random rows, one
global RNG, training before dataset freeze, and committing generated data.

## Simulation and provenance

The 12-tenant, seven-day Pilot covers SMALL/MEDIUM/LARGE and
OFFICE_CENTRIC/HYBRID/REMOTE_CENTRIC independently. Tenant/day latent
multipliers, a timezone-aware UTC clock, user login affinity, shared office NAT,
stable/ephemeral remote sources, morning concentration, high-activity periods,
and bounded password-mistake/success episodes create coherent benign variation.
Primary login timestamps include a tenant/user/day-scoped second jitter so the
Pilot does not expose a minute-boundary generator shortcut.
Numeric ranges are `SIMULATION_PRIOR`; reduced user counts are `PILOT_SCALING`,
not real-world prevalence claims.

Synthetic account correlation is a deterministic SHA-256 grouping identity and
does not use the production HMAC secret. IPs are limited to RFC documentation
ranges. Raw usernames, email addresses, passwords, tokens, and PII are absent.

## Storage and integrity

The immutable raw archive contains Authentication Event v2 JSONL and Feature
Snapshot v1 Parquet. Processed source and tenant tables are typed Parquet. The
tenant table is a dense five-minute grid: `NO_ACTIVITY` rows contain true zero
features. Missing pipeline output is an integrity failure and is never converted
to zero. Source grids are bounded from first observation through two hours after
their last observation.

Generation starts in a unique `.generating` directory. A final dataset path is
created only after event/snapshot reconciliation, logical-invariant checks,
provenance, hashes, and a `COMPLETE` manifest. Existing outputs are never
overwritten. The logical fingerprint excludes run UUID and elapsed time.

## Leakage and future split foundation

Forbidden predictive inputs are scenario/attack labels, rule/detection fields,
campaign/risk fields, response decisions/commands/results, and response-created
429 information. IDs are grouping metadata, not numeric features. A future
split manifest must prevent tenant and seed overlap, preserve time, keep an
episode within one split, and reserve unseen attack variants for evaluation.

## Assumptions and validation evidence

The simulator assumes a fixed UTC observation interval, explicitly configured
synthetic priors, and stable event-contract semantics during one dataset run.
These assumptions support reproducible engineering validation; they do not make
the generated rates estimates of real organizational behavior.

The Pilot produced 1,797 Authentication Event v2 records and 1,797 canonical
Feature Snapshot v1 records. Every event passed schema validation, event and
snapshot IDs reconciled one-to-one, no duplicate IDs or logical-invariant
violations were found, and the quality audit passed. A same-config rerun matched
the dataset fingerprint, configuration hash, and processed Parquet hashes.
Representative live HTTP parity passed for ordinary login, password mistake
followed by success, shared NAT, and a short benign burst. The ignored Pilot
manifest and audit files are the authoritative machine-readable evidence.

## Known limitations

Synthetic behavior cannot represent all organizations. Priors are not empirical
prevalence. HTTP parity covers representative scenarios, not every behavior.
Pilot scaling is below the planned final population. There is no ML performance
evidence. Dataset v1 parameters remain subject to Pilot review and must use fresh
seeds. The deterministic offline state reproduces canonical event-time feature
semantics, not production wall-clock Redis expiry or Kafka delivery lifecycle
behavior.

## Presentation explanation

SENTINEL-X does not generate arbitrary feature CSV files. Synthetic behavior is
converted into the canonical authentication-event contract and processed with
the production feature processor. Representative real HTTP scenarios validate
semantic parity, reducing train-serving skew while retaining deterministic,
accelerated generation.

## Engineering lessons

Preserve rationale, rejected alternatives, assumptions, limitations, and
validation evidence. Dataset code is production-quality research code. Missing
is not zero. Synthetic parameters require provenance. Pilot data is development
data. Leakage resistance must be structural rather than dependent on researcher
memory.

## Task 8.1: frozen Behavioral Authentication Dataset v1

Dataset v1 keeps the Pilot's canonical path: Authentication Application Event
v2 is processed by the production `AuthenticationFeatureProcessor` with the
deterministic offline state adapter, then evaluated by the production
`CredentialStuffingDetector.evaluate`. No feature formula or rule threshold is
duplicated in dataset code. Rule and feature configuration hashes and the source
Git SHA are pinned in the manifest.

### Attack taxonomy and blind spots

The factorized taxonomy varies topology, pacing, timing, source strategy, and
account strategy. K1 concentrated, K2 distributed, and K3 suspicious-success
transition preserve the existing detector's known positive space. E1 low and
slow, E2 distributed low volume, E3 burst/rest, E4 jittered slow, E5 source
rotation, and E6 compound cover controlled blind-spot hypotheses without claiming
universal attacker coverage. Parameter bounds and their `SIMULATION_PRIOR`,
`RULE_BOUNDARY`, or design provenance are stored in
`configs/attack-provenance-v1.yaml`.

We did not define Rule-Evasion attacks only by choosing values below documented
thresholds. Every candidate attack was processed through the same canonical
feature pipeline and current Credential Stuffing rule evaluator. Only episodes
producing zero rule detections were accepted into the Rule-Evasion benchmark.
Known attacks were preserved separately so the benchmark would not be
artificially biased against the rule-based detector.

Attack variants were overlaid onto frozen benign timelines rather than generated
in isolation. This keeps background traffic constant across detector comparisons,
so later performance differences are more attributable to the detector rather
than different random benign traffic. The background fingerprint is checked
before and after overlay.

### Hard negatives, splits, and sequences

HN1 large morning surge, HN2 shared NAT with mistakes, HN3 password-reset wave,
HN4 remote-diversity surge, and HN5 high-activity elevated-mistake day are labeled
separately as non-attacks. They are stress cases, not prevalence estimates, and
span tenant-size/work-style combinations to discourage single-factor shortcuts.
In HN1, `LARGE` names the within-episode morning authentication surge (14--18
successful users), not the tenant `SizeClass.LARGE` enum. Applying HN1 across all
tenant archetypes is intentional: restricting that label to LARGE tenants would
make tenant size a direct hard-negative shortcut.
Likewise, `MORNING` names the benign morning-login burst template, not a strict
wall-clock placement guarantee: its 48 episodes are deliberately spread across
hours (only 2 happen to equal the tenant profile's nominal morning hour). This
prevents the hard-negative label from being recoverable from hour alone, but it
also means HN1 must not be used to estimate real morning-traffic prevalence.

The first 48 tenants are development entities and the remaining 12 are sealed
holdouts. Development data uses 21 days of normal-only training, seven days of
benign validation/calibration, and seven future test days; holdout tenants appear
only in test. Pilot, benign, attack, and hard-negative seeds are distinct.
Episode intervals never cross a split. Labels are stored separately from feature
tables.

Source and tenant sequences use stride one and horizons of 6, 12, and 24
five-minute windows (30, 60, and 120 minutes). Ordering is event-time stable and
sequences cannot cross entity or split boundaries. Explicit dense-grid
`NO_ACTIVITY` is a real zero state; missing observations are not imputed as zero.
Overlapping sequences are useful correlated views, not statistically independent
samples, so evaluation must also report episode-level metrics.

### Shortcut and freeze policy

Audits check forbidden label/response fields, entity and seed isolation, attack
hour concentration, source/account identity domains, background pairing,
tenant-archetype coverage, group distributions, and a diagnostic single-feature
decision stump. The stump is a shortcut warning diagnostic only; it is not a
trained final model or performance claim.

Generation writes a unique temporary directory and transitions from
`GENERATING` to `VALIDATING`. Every critical gate must pass before atomic rename
to the logical Dataset v1 path and state `FROZEN`; otherwise state is `FAILED`.
The stable fingerprint covers deterministic data, config, provenance, splits,
and audits while excluding elapsed time and temporary run identity. Frozen data
must not be modified or regenerated in place before model work.

### Why table

| Decision | Rationale |
|---|---|
| Factorized attack taxonomy | Separates behavioral axes and makes coverage inspectable. |
| Production Rule acceptance | Prevents threshold drift and duplicated detector logic. |
| Zero-detection evasion definition | Makes evasion relative to observed canonical rule output. |
| Frozen background overlays | Holds benign traffic constant across later comparisons. |
| Known benchmark preservation | Avoids constructing a benchmark biased against the rule detector. |
| Hard-negative combinations | Tests behavioral structure instead of easy volume or tenant shortcuts. |
| Normal-only training split | Keeps synthetic attacks out of unsupervised fitting. |
| Benign threshold calibration | Prevents evaluation attacks from determining thresholds. |
| Tenant holdout | Measures transfer to unseen synthetic organizations. |
| Seed isolation | Prevents random-stream reuse across Pilot, train, and test. |
| 30/60/120-minute horizons | Supports short, medium, and longer temporal context without choosing a model. |
| Episode metrics | Avoids treating overlapping windows as independent evidence. |
| Shortcut audit | Surfaces generator artifacts before model development. |
| Dataset freeze before model work | Prevents model feedback from silently reshaping the benchmark. |

### Dataset card and limitations

Each frozen output contains the generated **SENTINEL-X Behavioral Authentication
Dataset v1** card with purpose, research questions, composition, splits,
provenance, intended use, exclusions, quality state, hashes, and limitations.

Dataset v1 is a controlled synthetic behavioral security benchmark and is not
claimed to represent the full distribution of real enterprise authentication
traffic. Rule-Evasion episodes are defined relative to the current SENTINEL-X
Credential Stuffing Rule Detector version, not as universally undetectable
attacks.

The synthetic benchmark does not reproduce every real attacker strategy.
Parameter envelopes are controlled research priors unless externally supported;
generator diversity cannot prove real-world representativeness. Hard-negative
scenarios are selected stress cases, not estimates of real prevalence.
Overlapping temporal sequences are not statistically independent samples.
Dataset v1 does not itself prove that ML can detect the evasion attacks. Task 8.1
trains no model and makes no claim that AI detects unseen attacks, that one model
family is superior, that the dataset models real attackers accurately, or that
the current rule detector is ineffective.
