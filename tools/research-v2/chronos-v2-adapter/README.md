# NONCANONICAL Chronos-2 v2 qualification and model replay

The qualification adapter remains CPU-only and its production model bridge is
blocked. The separate offline replay runner below accepts only public synthetic
or reference inputs and issues no collection or eligibility authority.

`adapter.py` calls the existing `OpportunityTimes` and `reduce_feature` functions.
It keeps all 24 proposal positions, 60 context buckets, and one separate target
bucket. Context admits event-time < D and ingest-time <= D; target admits
[D,D+60) and ingest-time <= D+180. Unknown coverage remains UNKNOWN. Resource
SERVICE records cannot be inserted into the TENANT training batch.

Values, categorical availability, and usable/non-usable boolean mask are distinct.
UNKNOWN/FAILED_COLLECTION/NOT_INSTRUMENTED/NOT_APPLICABLE have null values and
false masks. Coverage-backed OBSERVED_EMPTY is usable zero; a missing source is
not such evidence. No imputation, fitting, learned vocabulary or threshold exists.

Storage uses temporary `[bucket, feature]` tuples. This is an explicit local
serialization choice, NOT the final model API axis or a research freeze. The
model API bridge is deliberately disabled. `chronos_handoff` refuses all-missing
contexts first; every other context remains blocked by
`CHRONOS_API_MASK_BRIDGE_NOT_QUALIFIED`. No callback can invoke a model.

TrainingBatch is restricted producer-side data. It validates TRAIN_NORMAL, run,
tenant, schema/spec/order and original identity constraints. Model context
serialization contains only allowlisted structural fields, scalar/null values,
statuses, masks and relative time offsets. No identity, split/truth, diagnostics,
or target can be serialized into that context. The target has a distinct type
and restricted output directory. `ModelInputReader` supplies the existing
model-inputs-only path boundary; this API is not an OS sandbox. Real deployment
still needs independently enforced process/file permissions and forecast receipts.

## Real Scope C

`qualify_scope_c.py` reads only 1,857 pinned original TRAIN events and the pinned
prior analysis. It reuses the prior schema/raw audit instead of rerunning it.
The three candidate contexts are `(60,24)` and restricted targets `(1,24)`.
Previous observed-subset arithmetic is retained in restricted diagnostics only.
No VALIDATION or TEST raw file is read or used to fit or select anything.

Qualification reports are in `.tmp-dv2-chronos-adapter-20261109-a/real-scope-c/`.
Those real contexts are all unavailable and cannot be handed to Chronos. They
are not three established independent training examples; they repeat one group.

## Synthetic evidence and tests

`tests/test_adapter.py` uses separate, explicitly synthetic producer/collector
inventory and custody pins, independent of Scope C. It executes actual reducers
and their missingness/coverage gates. Positive synthetic cuts do not attest any
live role, clock, storage or physical independence.

`test_signed_cut_integration.py` additionally reuses the existing signed
IndependentCutVerifier, actual local P1/P2 and native journal fixture. One valid
slot is passed to the adapter; the other 59 are not promoted. The default project
venv lacks the signature backend. Only the test process uses existing bundled
cryptography and a SHA-verified CFFI backend staged in this task's scratch.
No package is installed into a project/system environment. Operational dependency
pinning remains a separate requirement.

Tests cover partial categorical missingness, empty vs unknown, D/D+180 and
half-open boundaries, future events/custody, identifiers and labels, source/run/
tenant and schema/order, target access, masked zero and finite numeric guards,
and the existing v1 CPU shape helpers. No v1 experiment is executed.

## Chronos API status

Existing official source pin: `10afa9ebe016e514f9d7dc1aa873f66af57e116b`.
Checkpoint pin: `amazon/chronos-2@29ec3766d36d6f73f0696f85560a422f50e8498c`.
Read-only review of that exact upstream source confirms variate-major prediction
input and NaN/binary-mask handling internally. It does not establish a pipeline
API for the four Dataset-v2 missingness categories. No zero substitution or
categorical-to-covariate feature change is authorized. Current local Chronos
package/checkpoint bytes are absent from the inspected locations; remote installed
parity is UNKNOWN. The detailed API review and provenance are in the task report.

## Offline model replay

Use Python 3.13 and the Dataset-v2 dependency environment. Set `PYTHONPATH` to
`tools/research-v2/dataset-v2/src` and `tools/research-v2/foundation-training`
using the host's path separator. Run the context-only process with access to a
pinned file under `model-inputs/`. Keep the target and any labels outside its
filesystem access. The following commands use separately pinned inputs and fresh
outputs. Replay receipts record actual wall time, with mode `OFFLINE_REPLAY_ONLY`.

```bash
python -B tools/research-v2/chronos-v2-adapter/research_replay.py forecast \
  --dataset-root "$CTX_ROOT" --context model-inputs/public-context.json \
  --context-sha256 "$CTX_SHA" --origin PUBLIC_SYNTHETIC \
  --decision "$D_UTC_Z" --output "$FORECAST"
python -B tools/research-v2/chronos-v2-adapter/research_replay.py score \
  --forecast "$FORECAST" --forecast-sha256 "$FORECAST_SHA" \
  --target "$RESTRICTED_TARGET" --target-sha256 "$TARGET_SHA" --output "$REPORT"
```

The evaluator-only target JSON has `origin`, `context_sha256`, `decision`,
`cohort`, and a single target row under `values`, `availability`, `mask`.
The scoring path binds both inputs, rejects a future cutoff and duplicates, and
reports per-feature MAE and scored/available counts separately by source, model,
artifact pin, origin, and attack cohort. It fits no threshold. Comparisons with
different denominators must be interpreted on their common scored observations.
Synthetic and v1 reference results have no official eligibility.

Persistence requires no model packages. To exercise Chronos-2, Toto 2.0, or
TimesFM with local checkpoints, set `HF_HUB_OFFLINE=1` and
`TRANSFORMERS_OFFLINE=1`. Append `--model chronos2|toto2|timesfm25` for the desired
model, `--checkpoint` with a local directory, and `--checkpoint-set-sha256` with
the approval-pinned digest of its checksum file set. Choose `--device cuda` only
on an allocated GPU. Exact upstream source and model revisions are retained in
`../model-smoke/revisions.env`. Use separate pinned package environments for
the families and record the installed dependency export and the hardware.
Chronos uses the median with NaN for unavailable cells. Toto uses an explicit
per-variate mask. TimesFM abstains on channels with missing context rather than
passing them into its interpolation path. MOMENT is registered as incomplete
until a forecast head is qualified. All native output shapes are checked.

The established v1 synthetic LoRA train/eval commands and strict environment,
checkpoint, and GPU checks remain in `../foundation-training/README.md`.
That reference has 115-minute context and a 5-minute target. The separate v2
60-minute context and 1-minute target contract stays intact. Formal fit needs a
frozen feature specification, causally verified qualified TRAIN/VALIDATION
inputs, fit policy, and a protected compute environment. Never substitute the
v1 reference arrays or this replay output for those inputs.
