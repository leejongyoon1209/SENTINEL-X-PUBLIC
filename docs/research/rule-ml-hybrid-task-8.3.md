# Task 8.3 Rule-only vs ML-only vs Hybrid operational evaluation

## Outcome

Task 8.3 is an offline evaluation on frozen synthetic Dataset v1. The experiment
preserves a useful but uncomfortable result: Source h6 Isolation Forest rescues all
720 frozen Rule-evasion episodes in every seed, but it also produces a high
hard-negative false-alert burden. The primary 1% final-Hybrid validation budget does
not reduce that TEST-C burden relative to the frozen ML-only threshold, so H7 is not
supported. This is not a deployment recommendation.

The authoritative machine-readable result is
[`task-8.3-operational-evaluation.json`](../../tools/behavioral-dataset/results/task-8.3-operational-evaluation.json).
[`task-8.3-operational-evaluation.md`](../experiments/task-8.3-operational-evaluation.md)
is generated from it.

## Frozen assets and evaluation semantics

- Dataset `behavioral-auth-v1` remains `FROZEN`/`PASS`, fingerprint
  `08f6eb5fcb461e05899c39873df91e2767273d45d8a3e012e3d4e87fb09fddee`.
- Split manifest SHA-256 is
  `7ef1625db03e129b805c134befe0b24f4efb04aae6c573b22f541dc5b87a8d5b`.
- The only ML component is frozen Source h6 Isolation Forest, seeds 82001-82005.
  Neither model nor scaler is fit in Task 8.3.
- The common decision key is exactly `(tenant_id, window_end)`. The 604,020 unique
  Tenant h6 keys are the common universe. Eligible Source h6 scores map by exact key
  and collapse by maximum; 177,711 keys have a score and 426,309 remain explicitly
  unavailable. A partly eligible multi-Source key remains available.
- Rule replay invokes the existing canonical `CredentialStuffingDetector`. One or
  more positive snapshot decisions collapse to one binary Rule decision at the key.
  Of 364 positive Rule keys, 229 had multiple positive supporting snapshots; no
  duplicate alert was counted.
- An ML-unavailable key remains in the common denominator, produces no ML alert, and
  leaves Hybrid to the Rule. No score is imputed. This retains Source h6 warm-up cost.
- Common benign denominators are 83,512 for TEST-A, 111,966 for TEST-B, and 1,891 for
  TEST-C for every strategy and every seed.
- An episode is detected by the first positive common key after `attack_start` and at
  or before frozen `attribution_end` for the same tenant. Warm-up is not subtracted.
- Mean is arithmetic, standard deviation is population (`ddof=0`), and median/p90/p95
  use NumPy's linear percentile method. Undetected episodes add no synthetic delay.

## Calibration

ML-only uses the frozen Task 8.2 1% thresholds: 0.5758492351, 0.5995396376,
0.6031220555, 0.6034154892, and 0.5782970786 for seeds 82001-82005. Hybrid thresholds
are separate provenance and use only final-Hybrid FPR on the 96,528 common
`VALIDATION_BENIGN` opportunities. Rule validation FPR is zero, so all budgets are
feasible.

| Budget | Seed 82001 | 82002 | 82003 | 82004 | 82005 |
|---:|---:|---:|---:|---:|---:|
| 0.5% | 0.6211126447 | 0.6327057481 | 0.6444926262 | 0.6423598528 | 0.6155729890 |
| 1.0% | 0.5555980206 | 0.5762548447 | 0.5821541548 | 0.5784751773 | 0.5579898357 |
| 2.0% | 0.4803926647 | 0.5018767118 | 0.5002251863 | 0.5006209016 | 0.4909175634 |

Observed final-Hybrid validation FPR is at or below each budget for every seed. TEST
labels do not influence these thresholds or any policy choice.

## Primary operational results

Five-seed arithmetic mean +/- population standard deviation. Episode counts with zero
standard deviation were identical in all five seeds.

| Strategy | TEST-A FPR | TEST-B FPR | TEST-C FPR | TEST-D detected | TEST-E detected | TEST-E median delay |
|---|---:|---:|---:|---:|---:|---:|
| Rule-only | 0 +/- 0 | 0 +/- 0 | 0 +/- 0 | 312 +/- 0 / 360 | 0 +/- 0 / 720 | N/A |
| ML-only | 0.008107 +/- 0.000115 | 0.008719 +/- 0.000096 | 0.183924 +/- 0.017578 | 61 +/- 0 / 360 | 720 +/- 0 / 720 | 1,679.2 +/- 0.4 s |
| Naive OR | 0.008107 +/- 0.000115 | 0.008719 +/- 0.000096 | 0.183924 +/- 0.017578 | 312 +/- 0 / 360 | 720 +/- 0 / 720 | 1,679.2 +/- 0.4 s |
| Budgeted Hybrid 1% | 0.010195 +/- 0.000071 | 0.010868 +/- 0.000103 | 0.195346 +/- 0.010463 | 312 +/- 0 / 360 | 720 +/- 0 / 720 | 1,679.0 +/- 0 s |

Rule-only TEST-D median/p90/p95 delays are 304.0/447.8/462.9 seconds. For ML-only
TEST-E they are 1,679.2/1,816.0/1,841.1 seconds. Missing Rule-only TEST-E delay is
reported as null, not zero.

Across TEST-D and TEST-E, each seed has `RULE_ONLY exclusive = 251`, `ML_ONLY
exclusive = 720`, `BOTH = 61`, and `NEITHER = 48`. These are mutually exclusive
complementarity categories, not detector totals. Rule total detected is
`RULE_ONLY exclusive + BOTH = 312`; ML total detected is `ML_ONLY exclusive + BOTH =
781`. ML rescue rate among Rule misses is 0.9375; Rule rescue rate among ML misses is
0.8395. All counts and rates are identical in all five seeds.

## False-alert burden and hard negatives

On TEST-C, ML-only/Naive OR produce 347.8 +/- 33.241 false-alert decisions,
1,839.238 +/- 175.785 per 10,000 common opportunities, and 72.2 +/- 3.6 false-alert
tenant-days. Hybrid 1% produces 369.4 +/- 19.785, 1,953.464 +/- 104.626 per 10,000,
and 75.0 +/- 0.632 tenant-days. A false-alert tenant-day is a count of one unique
`(tenant_id, calendar_day)` pair with at least one false positive; 72.2 and 75.0 are
counts, not rates. False-alert tenant-day rate is N/A because the frozen protocol
defines no canonical denominator or rate metric. The primary rescue costs are
respectively 0.4831 and 0.5131 additional TEST-C false alerts per additional TEST-E
episode.

Canonical hard-negative identifiers come only from frozen metadata. Each strategy
cell below is `false-positive count +/- population std; FPR +/- population std`
across the five stored seeds.

| Canonical scenario | Eligible common opportunities | Rule | ML-only | Naive OR | Hybrid 1% |
|---|---:|---:|---:|---:|---:|
| `HN1_LARGE_MORNING_SURGE` | 335 | 0 +/- 0; 0 +/- 0 | 110.0 +/- 22.154; 0.328358 +/- 0.066131 | 110.0 +/- 22.154; 0.328358 +/- 0.066131 | 113.6 +/- 21.556; 0.339104 +/- 0.064345 |
| `HN2_SHARED_NAT_WITH_MISTAKES` | 309 | 0 +/- 0; 0 +/- 0 | 114.0 +/- 0; 0.368932 +/- 0 | 114.0 +/- 0; 0.368932 +/- 0 | 114.0 +/- 0; 0.368932 +/- 0 |
| `HN3_PASSWORD_RESET_WAVE` | 336 | 0 +/- 0; 0 +/- 0 | 20.2 +/- 4.792; 0.060119 +/- 0.014261 | 20.2 +/- 4.792; 0.060119 +/- 0.014261 | 24.4 +/- 0.490; 0.072619 +/- 0.001458 |
| `HN4_REMOTE_DIVERSITY_SURGE` | 421 | 0 +/- 0; 0 +/- 0 | 0 +/- 0; 0 +/- 0 | 0 +/- 0; 0 +/- 0 | 0 +/- 0; 0 +/- 0 |
| `HN5_HIGH_ACTIVITY_ELEVATED_MISTAKE_DAY` | 490 | 0 +/- 0; 0 +/- 0 | 103.6 +/- 12.093; 0.211429 +/- 0.024680 | 103.6 +/- 12.093; 0.211429 +/- 0.024680 | 117.4 +/- 2.332; 0.239592 +/- 0.005098 |

No hard-negative episodes overlap and no collapsed Source key has conflicting
scenario/episode attribution. Frozen metadata defines no multi-label semantics, so
each Tenant h6 label is used once and no mapping rule is invented. Attack factors use
the complete canonical episode-level `condition_id`, topology, pacing, timing,
source strategy, and account strategy fields. Coverage is 1,080/1,080 for every
dimension; nothing is inferred from behavior. Detailed per-strategy, per-seed factor
tables remain in the JSON.

## Sensitivity and hypotheses

Hybrid TEST-C mean FPR is 0.1431 at the 0.5% validation budget, 0.1953 at 1%, and
0.2432 at 2%. All three detect 720/720 TEST-E episodes in every seed. The primary 1%
policy remains fixed despite being worse than Naive OR on TEST-C in this benchmark.

- H5: **SUPPORTED**. ML-only detects more TEST-E episodes than Rule-only in 5/5 seeds.
- H6: **SUPPORTED**. Naive OR both rescues TEST-E and adds TEST-C alerts in 5/5 seeds.
- H7: **NOT SUPPORTED**. Hybrid 1% does not reduce TEST-C alerts below Naive OR in any
  seed, although it retains non-zero Rule-miss rescue.

These classifications follow the precommitted direction rules without qualitative
override or post-test magnitude criteria.

## Interpretation and limits

The Hybrid 1% threshold is less restrictive than the Task 8.2 ML-only threshold
because its budget denominator is the larger common universe, which includes 73,283
ML-unavailable validation opportunities. The result demonstrates why an identical
percentage label does not make the two thresholds interchangeable. It does not prove
that ML should replace or augment the Rule Detector.

Dataset v1 is controlled synthetic evidence, not a production prevalence estimate.
Tenant-level episode credit is operational rather than causal Source attribution.
No drift, lifecycle, analyst-cost, or external-data evidence is present. Scores are
not attack probabilities and must not be converted into campaign risk percentages.

## Reproduction

Restore the ignored frozen Dataset v1 and Task 8.2 `.ml-artifacts`, then run from the
repository root:

```text
mingw32-make task-8.3-evaluate
```

Two independent executions produced identical JSON and Markdown bytes. Scientific
payload SHA-256 is
`4392afc8f6ad163c4efe7a4b24b22f1bab737c44b399232b407bb02850804b74`;
tracked JSON file SHA-256 is
`5835f5823dc3512e9fd01ce3e4037925b31d4af8884d63fe700aaf9956d293cf`.

## Project/research evolution log

Task 8.3 adds only the frozen offline Rule/ML/Hybrid comparison, shared-universe
correctness tests, provenance, and reports. Dataset v1, Task 8.2 artifacts, production
Rule behavior, service topology, event contracts, dependencies, and runtime behavior
remain unchanged. Production ML integration remains explicitly deferred.
