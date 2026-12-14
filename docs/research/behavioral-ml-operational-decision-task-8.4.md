# Task 8.4 behavioral ML operational decision and research closure

## Outcome

Task 8 is complete as a reproducible research phase. Behavioral anomaly detection
demonstrated strong complementary coverage against rule-evasion credential
stuffing, but its observed hard-negative false-positive burden prevented
operational promotion to production alert authority. SENTINEL-X retains the
canonical Rule Detector as the authoritative production detector and preserves
Source h6 Isolation Forest as an offline research reference.

This is evidence synthesis and an engineering decision, not a new experiment.
Task 8.4 adds no H8, model training, scaler fit, threshold tuning, Dataset change,
runtime inference, Kafka path, campaign/response behavior, or Security Console UI.

## Evidence traceability

| Claim | Classification | Repository evidence |
|---|---|---|
| Dataset v1 is frozen and leakage-controlled | Observed | [`behavioral-dataset-task-8.md`](behavioral-dataset-task-8.md), Dataset fingerprint and split hash in the [asset manifest](task-8-frozen-assets.md) |
| Deep temporal models were not uniformly superior | Observed | Task 8.2 [research report](behavioral-anomaly-models-task-8.2.md) and [scorecard](../experiments/task-8.2-scorecard.md) |
| Rule and Source h6 IF are complementary | Observed | Task 8.3 [research report](rule-ml-hybrid-task-8.3.md) and authoritative [JSON](../../tools/behavioral-dataset/results/task-8.3-operational-evaluation.json) |
| Validation-budget success does not establish hard-negative safety | Observed | H7 `NOT_SUPPORTED` and TEST-C results in the Task 8.3 artifacts |
| Rule remains authoritative and ML is not approved for production alerts | Decision | [ADR 0017](../decisions/0017-do-not-promote-behavioral-ml-to-production-alert-authority.md) |
| Results generalize to real enterprise prevalence | Not established | Dataset v1 is controlled synthetic evidence; no external or runtime validation was performed |

## Research evolution

### Task 8.0: foundation before models

The fixed Rule gave deterministic Credential Stuffing detection, but a known
behavioral blind spot motivated the question of whether anomaly detection could
eventually complement it. Task 8.0 first established an event-time offline adapter,
canonical Authentication Event v2 to Feature Snapshot v1 processing, deterministic
simulation, integrity checks, and real-HTTP semantic parity. This challenged the
assumption that a convenient feature CSV would faithfully reproduce production
semantics. The resulting lesson was to validate data and train/serve parity before
model work; Pilot data remained generator-development data rather than evidence.

### Task 8.1: adversarial and hard-negative benchmark

The Pilot did not test the Rule blind spot or benign lookalikes. Task 8.1 expanded
the foundation into frozen `behavioral-auth-v1` with tenant/time/seed separation,
known attacks, rule-relative evasion attacks, sealed holdout tenants, and five
canonical hard-negative families. It preserved the negative limitation that
synthetic stress cases do not estimate real prevalence. The lesson was that attack
rescue cannot be interpreted without hard-negative and episode-level evidence.

### Task 8.1.1: readiness as a research prerequisite

Runtime observation showed that an HTTP process could remain live after a Kafka
consumer became inactive. Task 8.1.1 added consumer-thread supervision and made
pipeline readiness depend on consumer health and assignment, while leaving
liveness and at-least-once replay semantics intact. The exact cause of the original
permanent rejoin failure remained unproven and was documented rather than guessed.
The lesson was that a research pipeline cannot claim valid end-to-end evidence if
its required consumer can fail silently.

### Task 8.2: benign-trained anomaly baselines

With Dataset v1 frozen, Task 8.2 tested Isolation Forest, LSTM autoencoder, and a
TranAD-compatible model using normal-only training and benign-only calibration.
Source and Tenant views stayed separate and final candidates used five seeds.
Complex temporal models were not consistently superior, and no candidate balanced
known coverage, hard-negative behavior, and operational cost. Source h6 Isolation
Forest emerged as the simplest useful offline reference, not a production winner.
The negative model evidence and poor hard-negative behavior were retained.

### Task 8.3: operational trade-off on one universe

Task 8.3 replayed the unchanged Rule and frozen Source h6 IF on the same 604,020
Tenant h6 `(tenant_id, window_end)` opportunities. ML availability was explicit;
missing Source scores stayed in the denominator and were never imputed. Across the
1,080 attack episodes, exclusive complementarity was Rule 251, ML 720, both 61,
and neither 48. Rule detected 312/360 TEST-D and 0/720 TEST-E episodes; ML detected
61/360 and 720/720. Thus H5 and H6 were supported in all five seeds.

The safety result was negative. TEST-C mean FPR was 0 for Rule-only, approximately
0.183924 for ML-only and Naive OR, and approximately 0.195346 for the precommitted
1% Hybrid. The validation-budgeted Hybrid did not reduce hard-negative burden
relative to Naive OR; H7 was `NOT_SUPPORTED` in all five seeds. The lesson was that
a validation FPR budget does not guarantee hard-negative generalization.

### Task 8.4: operational decision

Strong rescue alone is insufficient for production promotion. False alerts are a
first-class operational cost, and production authority demands stronger evidence
than offline complementarity. ADR 0017 therefore retains the simpler Rule despite
its documented blind spot, rejects behavioral ML production alert and response
authority for now, and preserves the frozen ML reference for conditional future
study. This closes Task 8 without hiding negative evidence or forcing deployment.

## Production-readiness decision matrix

| Role | Decision | Evidence | Rationale | Consequence |
|---|---|---|---|---|
| Rule replacement | Rejected | TEST-D Rule 312/360; ML 61/360 | Replacement loses known-attack coverage. | Rule retained. |
| Unrestricted Rule + ML | Rejected | Naive OR TEST-C mean FPR about 0.183924 | Complementarity carries excessive hard-negative burden. | No combined production alert path. |
| 1% budgeted Hybrid | Rejected for now | H7 `NOT_SUPPORTED`; TEST-C mean FPR about 0.195346 | Validation calibration did not establish hard-negative safety. | No Hybrid production alert path. |
| Automatic response | Rejected | False-positive safety is not established. | ML cannot block, limit, disable, or contain. |
| Offline research | Approved | Frozen five-seed evidence and provenance exist. | Source h6 IF remains non-authoritative. |
| Future shadow mode | Eligible for future study | Could gather external non-authoritative evidence. | Separate approval and implementation required. |
| Analyst evidence | Eligible for future study | Complementarity may assist review when clearly labeled. | No present analyst/UI change. |
| Campaign enrichment | Eligible for future study | Signal value may be studied without alert authority. | No present campaign semantic change. |
| Production alert authority | Not approved | Hard-negative burden is uncontrolled. | Canonical Rule remains the sole authority. |

## Future eligible roles

Shadow mode may be studied as a non-authoritative observation path. Analyst
evidence may be studied only with clear provenance, uncertainty, and independent
review. Campaign enrichment may be studied only without changing detection,
campaign, response, or alert authority. These are future-study categories, not
approved designs or implementations.

## Future re-entry criteria

A future proposal must use a new versioned benchmark and must not mutate Dataset
v1 to obtain favorable results. It must expand hard-negative coverage, keep final
TEST sets out of tuning, and precommit new acceptance criteria before evaluation.
It must demonstrate improved hard-negative generalization and multi-seed
reproducibility, then obtain shadow-mode evidence before seeking alert authority.
Automatic response remains ineligible until false-positive safety evidence exists.

Any future inference runtime must define observable readiness and failure modes,
model lifecycle and drift controls, rollback and immediate disable semantics, and
complete provenance across model, configuration, threshold, and data versions.
Task 8.4 invents no numeric production SLA or acceptance cutoff.

## Rejected shortcuts

The decision does not select the best seed, tune against TEST, change thresholds,
redesign Hybrid, revive Tenant IF, modify Dataset v1, add hard negatives after
observing results, or relabel anomaly scores as probability. Those actions would
change the question or invalidate the frozen protocol rather than close it.

## Limitations

- Dataset v1 is synthetic and cannot establish industry-wide or enterprise
  prevalence, operator cost, or guaranteed generalization.
- Task 8.3 is offline; runtime inference reliability, latency, drift, lifecycle,
  rollback, and observability were not evaluated.
- Hard-negative families are controlled, frozen stress cases rather than exhaustive
  benign behavior, and their result applies to this benchmark version.
- Five seeds do not cover architecture or data uncertainty.
- Scores are anomaly rankings, not calibrated attack probabilities or campaign
  risk.
- Existing final TEST evidence cannot be reused for later tuning. Re-entry needs a
  new versioned benchmark and protocol.
- No numeric production FPR, precision, latency, or rescue SLA is established.

## Closure

Task 8.0 established trustworthy behavioral data engineering; Task 8.1 froze an
adversarial and hard-negative benchmark; Task 8.1.1 hardened the runtime evidence
path; Task 8.2 compared one-class anomaly baselines; Task 8.3 measured Rule/ML
complementarity and safety cost; and Task 8.4 made the operational decision.

The result is not “ML bad” or “Rule good.” Behavioral ML has demonstrated research
and complementary signal value, but production alert authority is not justified by
the current safety evidence. The Rule remains authoritative, the frozen ML reference
remains available for properly governed future study, and Task 8 closes without
production ML integration.
