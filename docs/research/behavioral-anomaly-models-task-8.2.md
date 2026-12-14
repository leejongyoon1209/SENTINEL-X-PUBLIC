# Task 8.2 behavioral anomaly model baselines

## Outcome

Task 8.2 is offline research, not a production detector. Isolation Forest, an LSTM
autoencoder, and a repository-compatible TranAD variant were trained only on benign
Dataset v1 sequences without changing the frozen benchmark. None is acceptable for
autonomous runtime use. Source Isolation Forest is the most useful research baseline,
but at the 1% operating point its hard-negative FPR is 8.70% and it detects only
16.94% of known attack episodes. This is not a deployment recommendation.

The authoritative detailed values are
[`task-8.2-scorecard.json`](../../tools/behavioral-dataset/results/task-8.2-scorecard.json).
[`task-8.2-scorecard.md`](../experiments/task-8.2-scorecard.md) is generated from the
ignored experiment registry and is not hand-maintained.

## Frozen evidence and leakage controls

- Dataset `behavioral-auth-v1`: `FROZEN`, quality `PASS`.
- Fingerprint: `08f6eb5fcb461e05899c39873df91e2767273d45d8a3e012e3d4e87fb09fddee`.
- Split manifest SHA-256: `7ef1625db03e129b805c134befe0b24f4efb04aae6c573b22f541dc5b87a8d5b`.
- 60 tenants (48 development, 12 sealed holdout), 1,080 attacks, 240 hard
  negatives, and zero attacks in training/calibration.
- Features, identities, and labels remain physically separate. Allowlisting admits
  seven Source or six Tenant behavioral fields; identity, split, label, episode,
  condition, and outcome fields are rejected as predictors.
- Loading verifies file hashes, logical fingerprint, label/index alignment, entity
  and five-minute time continuity, and holdout isolation.
- Scalers fit `TRAIN_BENIGN`; empirical higher-quantile thresholds use only
  `VALIDATION_BENIGN`. TEST-A through TEST-E do not influence fitting, horizon
  selection, or calibration.

## Experiment design

Source and Tenant models are separate. Horizons are 6, 12, and 24 windows (30, 60,
and 120 minutes); ablation seed is 82001. Deep horizons use final benign-validation
reconstruction loss: LSTM Source h12/Tenant h6 and TranAD Source h24/Tenant h12.
Isolation Forest Source/Tenant h6 was fixed in advance as the shortest, least-complex
baseline, not selected from test performance.

Final candidates use seeds 82001-82005 and report population mean and standard
deviation at 0.5%, 1%, and 2% validation-benign FPR. Scores increase with anomaly and
are neither probabilities nor campaign-risk percentages.

The combined model is not jointly trained. Source scores project to an exact matching
`(tenant_id, canonical window_end)` Tenant row; multiple Sources reduce by maximum.
Independently calibrated scores combine as
`max(source/source_threshold, tenant/tenant_threshold) >= 1`. Metrics use the Tenant
sequence universe, so a Tenant positive is not counted once per Source. No future
window is borrowed.

## Models and explanations

- Isolation Forest uses deterministic trees over flattened standardized sequences.
  It has no faithful native feature attribution, so feature/time outputs are labeled
  standardized behavioral deviations, not model attribution.
- LSTM encodes to a latent vector and reconstructs the full sequence. Explanations
  contain per-feature and per-time-step reconstruction errors.
- TranAD preserves dual decoders, two-phase focus-score self-conditioning, and an
  evolving adversarial loss. It omits MAML and full global-sequence training, so it is
  `sentinel-tranad-compatible-v1`, not an exact reproduction. Explanations use final-
  window feature/time reconstruction error; attention is explicitly not explanation.
  References: [PVLDB paper](https://doi.org/10.14778/3514061.3514067) and
  [authors' code](https://github.com/imperial-qore/TranAD).

No explanation includes raw identity. Source TranAD's seven feature heads disable a
PyTorch nested-tensor optimization and emit a performance-only warning.

## Results

Five-seed means at the 1% validation point:

| Model | View | Known recall | Evasion recall | AUPRC | Benign FPR | Hard-negative FPR | Known episode | Evasion episode | CPU ms/seq |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| IF | Source | 0.6450 | 0.8333 | 0.9029 | 0.0082 | 0.0870 | 0.1694 | 1.0000 | 0.0112 |
| IF | Tenant | 0.9854 | 0.9746 | 0.9745 | 0.0166 | 0.6711 | 0.8667 | 1.0000 | 0.0113 |
| IF | OR | 0.9867 | 0.9760 | 0.9718 | 0.0206 | 0.7002 | 0.8667 | 1.0000 | 0.0225 |
| LSTM | Source | 0.6231 | 0.8771 | 0.9195 | 0.0089 | 0.1056 | 0.1583 | 0.9861 | 0.0127 |
| LSTM | Tenant | 0.9982 | 0.9926 | 0.9889 | 0.0172 | 0.7406 | 0.8667 | 1.0000 | 0.0073 |
| LSTM | OR | 0.9982 | 0.9932 | 0.9669 | 0.0475 | 0.7452 | 0.8667 | 1.0000 | 0.0200 |
| TranAD | Source | 0.0278 | 0.0906 | 0.8617 | 0.0110 | 0.0116 | 0.1228 | 0.3806 | 0.0835 |
| TranAD | Tenant | 0.1361 | 0.5916 | 0.7474 | 0.0134 | 0.2026 | 0.8667 | 1.0000 | 0.0335 |
| TranAD | OR | 0.1376 | 0.5935 | 0.7134 | 0.0152 | 0.2039 | 0.8667 | 1.0000 | 0.1169 |

TEST-A/B/C are benign-only and TEST-D/E attack-only; undefined pure-class AUPRC and
AUROC are null. Paired known/evasion-versus-all-benign and overall rows provide AUPRC
and secondary AUROC. There is no point adjustment. Episode attribution is the frozen
`attack_start` through `attribution_end`, using the first real alert and retaining
misses. Source IF 1% mean delays are 177.34 seconds for detected known attacks and
1,462.07 seconds for detected evasion attacks. Its overall false alerts are 2.4083
per tenant-day; TEST-A/B/C are 2.0155, 2.3310, and 4.3667.

Tenant aggregation makes attack concentration obvious but resembles hard negatives.
OR raises recall while worsening false alerts and adds little over Tenant alone.
Longer context does not consistently help low-and-slow behavior: seed-82001 TranAD
Source evasion recall falls from 0.6260 at h6 to 0.0923 at h24, while LSTM is roughly
flat. The benign-validation selection is retained despite inconvenient test results.

## Hypotheses and recommendation

- H1 temporal context improves low-and-slow detection: **not supported**.
- H2 Source/Tenant views are complementary: **inconclusive operationally**; recall
  improves but hard-negative FPR is unacceptable.
- H3 benign-only anomaly detection generalizes to rule evasion: **supported with a
  major caveat** for IF/LSTM Source; false alerts prevent deployment.
- H4 Rule and ML have complementary failure modes: **supported offline**; ML catches
  frozen-rule evasions but confuses benign lookalikes. Hybrid runtime is deferred.

This deterministic synthetic benchmark does not estimate production prevalence or
cost. Five seeds do not span architecture uncertainty; CPU timing excludes network
and orchestration. Tenant episode attribution may credit any Tenant alert in the
frozen interval and is an operational-scope metric, not causal Source attribution.

Retain Source h6 Isolation Forest as a simple offline reference for a later, separately
specified rule-only/ML-only/Hybrid study. Do not integrate it into Detection Service,
automate response, or call its score a probability. Deployment requires external
frozen data, acceptable hard-negative FPR, stable attribution, drift/lifecycle design,
and an operator cost model.

## Reproduction

Run from `tools/behavioral-dataset` after `python -m uv sync --group dev`:

```text
python -m uv run python -m sentinel_dataset.ml.cli verify-dataset \
  --config configs/ml-baseline-v1.yaml --dataset ../../datasets/behavioral-auth-v1
python -m uv run python -m sentinel_dataset.ml.cli run \
  --repository ../.. --dataset ../../datasets/behavioral-auth-v1 \
  --config configs/ml-baseline-v1.yaml --model isolation_forest --view source \
  --horizon 6 --seed 82001 --artifacts .ml-artifacts \
  --registry .ml-artifacts/results.jsonl
python -m uv run python -m sentinel_dataset.ml.cli combine \
  --config configs/ml-baseline-v1.yaml --dataset ../../datasets/behavioral-auth-v1 \
  --selection configs/ml-selection-v1.json --artifacts .ml-artifacts \
  --registry .ml-artifacts/results.jsonl
python -m uv run python -m sentinel_dataset.ml.cli report \
  --config configs/ml-baseline-v1.yaml --dataset ../../datasets/behavioral-auth-v1 \
  --selection configs/ml-selection-v1.json --registry .ml-artifacts/results.jsonl \
  --json-output results/task-8.2-scorecard.json \
  --markdown-output ../../docs/experiments/task-8.2-scorecard.md
```

`.ml-artifacts` is ignored and holds checkpoints, scores, scalers, and the replay
registry. The tracked JSON retains aggregate metrics and dataset/config/split,
registry, scaler, score, software, device, threshold, horizon, and seed provenance.

## Always preserve the why

| Decision | Why | Rejected alternative | Why rejected | Assumption | Evidence needed | Validation evidence | Presentation |
|---|---|---|---|---|---|---|---|
| Normal-only fit | Tests unseen anomaly generalization | Train attacks | Label leakage | Benign history exists | Zero fit/calibration attacks | Frozen split audit | Anomaly baseline, not classifier |
| Separate views | Preserves operating meaning | Concatenate identities | Leakage/count ambiguity | Windows align | Alignment tests | Exact Tenant/time OR | Report all views |
| Validation horizons | Avoids test selection | Best TEST-E horizon | Invalid tuning | Benign loss is a proxy | Full ablation | Selection JSON | Keep poor tests visible |
| IF h6 fixed | Simplest baseline | Best test metric | Post-hoc optimization | Short context costs less | Ablation | Predeclared h6 | Baseline, not optimum |
| Benign thresholds | Controls unlabeled alert budget | Test F1 tuning | Leakage/prevalence bias | Validation is representative | TEST-A/B/C drift | Three fixed points | Requested != observed FPR |
| Five seeds | Shows first-order variance | Best seed | Selection bias | Five are informative | More replications | Mean ± std | No seed dropped |
| Normalized OR | Tests view complementarity | Aggregate metrics | No aligned decisions | Max per Tenant/time is useful | Alignment audit | Score-derived OR | Show recall/FPR trade-off |
| No winner | All fail a key criterion | Pick best F1 | Hides misses/false alerts | Runtime needs balance | External/operator evidence | Current scorecard | IF is research-only |
