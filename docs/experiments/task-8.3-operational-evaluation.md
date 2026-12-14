# Task 8.3 generated operational evaluation

> Generated from frozen Dataset v1 and Task 8.2 score artifacts; do not edit by hand.

Status: **OFFLINE EVALUATION ONLY**. Anomaly scores are neither attack probabilities nor campaign risk.

Values are five-seed population mean +/- standard deviation. Rule-only is replayed identically per seed.

| Strategy | TEST-A FPR | TEST-B FPR | TEST-C FPR | TEST-D episode detection | TEST-E episode detection | TEST-E median delay (s) |
|---|---:|---:|---:|---:|---:|---:|
| Rule-only | 0.000000 +/- 0.000000 | 0.000000 +/- 0.000000 | 0.000000 +/- 0.000000 | 0.866667 +/- 0.000000 | 0.000000 +/- 0.000000 | n/a |
| ML-only | 0.008107 +/- 0.000115 | 0.008719 +/- 0.000096 | 0.183924 +/- 0.017578 | 0.169444 +/- 0.000000 | 1.000000 +/- 0.000000 | 1679.200000 +/- 0.400000 |
| Naive OR | 0.008107 +/- 0.000115 | 0.008719 +/- 0.000096 | 0.183924 +/- 0.017578 | 0.866667 +/- 0.000000 | 1.000000 +/- 0.000000 | 1679.200000 +/- 0.400000 |
| Budgeted Hybrid 1% | 0.010195 +/- 0.000071 | 0.010868 +/- 0.000103 | 0.195346 +/- 0.010463 | 0.866667 +/- 0.000000 | 1.000000 +/- 0.000000 | 1679.000000 +/- 0.000000 |

## Hypotheses

- H5: **SUPPORTED** (5/5 seed directions).
- H6: **SUPPORTED** (5/5 seed directions).
- H7: **NOT_SUPPORTED** (0/5 seed directions).

The JSON artifact is authoritative for calibration, complementarity, delays,
hard-negative/factor breakdowns, false-alert burden, rescue cost, and provenance.
