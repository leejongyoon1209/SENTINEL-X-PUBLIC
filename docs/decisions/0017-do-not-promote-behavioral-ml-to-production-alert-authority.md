# ADR 0017: Do not promote behavioral ML to production alert authority

## Status

Accepted for Task 8.4 research closure. Acceptance records the engineering
decision; it does not approve an ML deployment.

## Context

The canonical Credential Stuffing Rule Detector is deterministic and is the
authoritative production detector, but frozen Dataset v1 exposes rule-evasion
blind spots. Tasks 8.0--8.3 therefore built a leakage-controlled synthetic
benchmark, compared benign-trained anomaly models, and evaluated the most useful
offline reference beside the unchanged Rule on one aligned opportunity universe.

The final empirical evidence is intentionally mixed. On 1,080 frozen attack
episodes, Rule and Source h6 Isolation Forest have complementary coverage:
`RULE_ONLY exclusive = 251`, `ML_ONLY exclusive = 720`, `BOTH = 61`, and
`NEITHER = 48`. Rule detects 312/360 TEST-D known episodes and 0/720 TEST-E
rule-evasion episodes; ML detects 61/360 and 720/720 respectively. However, on
TEST-C hard negatives the five-seed mean FPR is about 0.183924 for ML-only and
Naive OR and about 0.195346 for the precommitted 1% Hybrid. Rule-only FPR is zero.
H5 and H6 are supported in all five seeds; H7 is not supported in any seed.

These observations are from a controlled synthetic benchmark. Anomaly scores are
rankings, not probabilities or campaign-risk percentages.

## Decision

Retain the canonical Rule Detector as the authoritative production detector. Do
not integrate Source h6 Isolation Forest, another Task 8 model, or a Rule/ML
Hybrid as authoritative production alert generation at this stage. Behavioral ML
also receives no blocking, rate-limiting, account-disabling, containment, or
other automatic-response authority.

Preserve Source h6 Isolation Forest as a frozen offline research reference.
Shadow-mode evaluation, analyst evidence, and campaign enrichment are eligible
only for a separately approved future study; Task 8.4 implements none of them.

This is an evidence-conditional decision. ML retains research and complementary
signal value even though production alert authority is not approved.

## Evidence

- **Observed:** Task 8.2 found no candidate with acceptable hard-negative
  behavior, known-episode coverage, and operational cost. More complex temporal
  models were not consistently superior; Source h6 Isolation Forest was retained
  only as the simplest offline reference.
- **Observed:** Task 8.3 demonstrates genuine Rule/ML episode complementarity and
  strong Rule-evasion rescue across all five seeds.
- **Observed:** the same evaluation shows substantial TEST-C false-alert burden.
  A validation FPR budget did not guarantee hard-negative generalization: the 1%
  Hybrid did not improve TEST-C burden relative to Naive OR.
- **Decision:** production authority requires stronger safety and operational
  evidence than offline complementary coverage. H7 `NOT_SUPPORTED` is therefore
  decisive negative evidence, not a result to hide or tune away.
- **Limitation:** the evidence does not prove causal behavior, real-world
  prevalence, calibrated probability, or generalization beyond frozen Dataset v1.

The authoritative sources are the Task 8.2 scorecard, the Task 8.3 operational
evaluation JSON and report, and the frozen-asset manifest referenced below.

## Alternatives Considered

| Role | Decision | Evidence and rationale | Consequence |
|---|---|---|---|
| Replace Rule with ML | Rejected | Source h6 IF is substantially weaker on known attacks: 61/360 versus Rule 312/360. | Rule remains authoritative. |
| Unrestricted Rule + ML alerting | Rejected | Naive OR preserves complementary coverage but inherits ML's high hard-negative burden. | No ML-derived production alert. |
| 1% budgeted Hybrid alerting | Rejected for now | H7 is not supported; TEST-C mean FPR is not improved relative to Naive OR. | Validation-budget success is not treated as hard-negative safety. |
| ML-triggered automated response | Rejected | Current false-positive evidence cannot justify response authority. | No ML-driven blocking, limiting, disabling, or containment. |
| Offline research baseline | Approved | Frozen, reproducible complementary evidence exists. | Source h6 IF remains offline and non-authoritative. |
| Future shadow mode | Eligible for future study | It could collect non-authoritative external evidence without alert authority. | Requires a separate specification and approval. |
| Analyst evidence | Eligible for future study | Complementary signal may be useful when clearly labeled and independently reviewed. | No current UI or workflow change. |
| Campaign enrichment | Eligible for future study | A non-authoritative signal may inform later research. | No current campaign semantic change. |
| Production alert authority | Not approved | Attack rescue is insufficient while hard-negative safety remains uncontrolled. | Production behavior remains unchanged. |

## Rejected Alternatives

Rule replacement was rejected because it sacrifices known-attack coverage.
Unrestricted OR was rejected because it transfers the ML false-alert burden into
the alert stream. The precommitted 1% Hybrid was rejected for now because its
successful benign-validation calibration did not translate into TEST-C safety.
Automatic response was rejected because errors would have direct user impact.
Selecting a favorable seed, retuning on TEST, mutating Dataset v1, inventing a
post-hoc acceptance threshold, or reviving Tenant IF would invalidate the frozen
research protocol rather than resolve the evidence.

## Consequences

Production Rule behavior, Detection Service runtime, Kafka topics, campaign and
response semantics, Security Console, and NEXUS-HR remain unchanged. Task 8 closes
without forcing an ML deployment. The repository retains reproducible negative
and positive evidence for later comparison, including H7 `NOT_SUPPORTED`.

## Limitations

Dataset v1 is synthetic and does not establish real-world prevalence or operator
cost. Task 8.3 is offline and does not validate runtime inference, drift,
observability, latency, rollback, or lifecycle controls. Five seeds do not span
architecture uncertainty. The final TEST sets are spent evidence for this frozen
protocol and cannot become tuning data. No numeric production SLA is established.

## Future Re-entry Conditions

Reconsideration requires a new versioned benchmark rather than mutation of
Dataset v1; expanded hard-negative coverage; final TEST sets withheld from tuning;
and new acceptance criteria precommitted before evaluation. Evidence must show
improved hard-negative generalization and multi-seed reproducibility. Any path
toward alert authority must first pass separately approved shadow-mode validation.
No automatic-response authority is eligible until false-positive safety evidence
exists.

A future runtime proposal must also define rollback and immediate disable
semantics, inference observability and readiness, lifecycle and drift controls,
and provenance linking model, configuration, threshold, and data versions. These
are procedural and evidence requirements; Task 8.4 invents no numeric production
FPR, precision, latency, rescue, or other SLA.

## References

- [`behavioral-anomaly-models-task-8.2.md`](../research/behavioral-anomaly-models-task-8.2.md)
- [`rule-ml-hybrid-task-8.3.md`](../research/rule-ml-hybrid-task-8.3.md)
- [`behavioral-ml-operational-decision-task-8.4.md`](../research/behavioral-ml-operational-decision-task-8.4.md)
- [`task-8-frozen-assets.md`](../research/task-8-frozen-assets.md)
