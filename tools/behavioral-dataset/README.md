# Behavioral dataset tool

This tooling generates the non-benchmark Task 8.0 Pilot and the frozen Task 8.1
Behavioral Authentication Dataset v1. Both emit canonical
Authentication Event v2 JSONL, processes terminal events with the production
`AuthenticationFeatureProcessor`, and writes typed Parquet archives, dense tenant
windows, bounded source windows, manifests, fingerprints, provenance, and audits.

Run from this directory:

```text
python -m uv sync --group dev
python -m uv run --group dev pytest
python -m uv run --group dev ruff check .
python -m uv run --group dev mypy src
python -m uv run --group dev python -m sentinel_dataset.cli \
  --config configs/pilot-v1.yaml --output ../../datasets --repository ../..

python -m uv run --group dev python -m sentinel_dataset.cli \
  --benchmark-v1 --config configs/benchmark-v1.yaml \
  --output ../../datasets --repository ../..
```

Generated `datasets/behavioral-auth-*` directories are ignored. A run writes to a
unique `.generating` directory and becomes the logical dataset path only after
event/snapshot reconciliation and quality validation. `NO_ACTIVITY` is an
explicit dense-grid state; absent pipeline output fails integrity and is never
converted to zero.

Dataset v1 adds nine factorized credential-stuffing conditions, five hard-negative
scenarios, canonical production-rule acceptance, 48 development and 12 sealed
holdout tenants, and source/tenant sequences of 30, 60, and 120 minutes. Its
manifest progresses through `GENERATING`, `VALIDATING`, and `FROZEN`; a failed
gate produces `FAILED` and never replaces the logical dataset path. The frozen
output is `datasets/behavioral-auth-v1` and must not be regenerated in place.

The simulator uses only documentation IP ranges and deterministic synthetic
correlation hashes. It accepts no credential or signing-secret configuration.
`REQUEST_REJECTED` remains excluded by the canonical Feature Service processor.

For representative real-HTTP parity, start the normal Compose runtime and run
the parity client on the same Docker network. It reads local credentials from
the ignored `.env` file without printing them and deletes only Feature Service
rolling-state keys between paired paths:

```text
docker compose run --rm --no-deps --env-from-file .env \
  -v "${PWD}/tools/behavioral-dataset:/task8" -w /task8 \
  -e PYTHONPATH=/task8/src feature-service \
  python -m sentinel_dataset.runtime_parity
```

The four cases are ordinary login, password mistake followed by success,
shared-NAT failures, and a short benign login burst. The command compares
counts, distinct counts, rates, account transitions, and window semantics. It
publishes only to the existing canonical topics and fails on incomplete or
non-equivalent output.

## Task 8.2 offline anomaly baselines

Task 8.2 trains and evaluates Isolation Forest, LSTM autoencoder, and a
TranAD-compatible model without changing frozen Dataset v1 or production services.
The experiment design, benign-validation horizon selection, commands, scorecard, and
limitations are documented in
`../../docs/research/behavioral-anomaly-models-task-8.2.md`.

Large checkpoints, `scores.npy`, caches, and the replay registry live under ignored
`.ml-artifacts/`. The tracked `results/task-8.2-scorecard.json` and generated Markdown
scorecard contain aggregate results and reproducibility hashes. Anomaly scores are
not probabilities or campaign risk percentages.

## Task 8.3 Rule/ML operational evaluation

Task 8.3 is also offline-only. It does not retrain a model or refit a scaler. It
replays the canonical Rule Detector and the five frozen Source h6 Isolation Forest
score artifacts on the shared Task 8.2 Tenant h6 `(tenant_id, window_end)` universe.
ML-unavailable opportunities remain in every denominator and receive no fabricated
score. The final Hybrid threshold is calibrated independently on `VALIDATION_BENIGN`.

From the repository root, run:

```text
mingw32-make task-8.3-evaluate
```

The command expects the ignored `datasets/behavioral-auth-v1` and `.ml-artifacts`
from Task 8.2. It writes the authoritative tracked JSON to
`results/task-8.3-operational-evaluation.json` and its generated summary to
`../../docs/experiments/task-8.3-operational-evaluation.md`. Detailed interpretation
is in `../../docs/research/rule-ml-hybrid-task-8.3.md`. No score is an attack
probability or campaign risk percentage.
