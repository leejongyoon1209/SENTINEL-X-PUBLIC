# Task 8 frozen research asset manifest

This manifest references frozen evidence; it does not duplicate ignored Dataset or
model files. Hashes are SHA-256 unless identified as Git object IDs.

## Dataset v1

| Field | Frozen value |
|---|---|
| Dataset | `behavioral-auth-v1` |
| Status / quality | `FROZEN` / `PASS` |
| Dataset fingerprint | `08f6eb5fcb461e05899c39873df91e2767273d45d8a3e012e3d4e87fb09fddee` |
| Split manifest | `7ef1625db03e129b805c134befe0b24f4efb04aae6c573b22f541dc5b87a8d5b` |
| Generation Git SHA | `543cddabb7a37dbcadd3874ac39204fdd3afb803` |

Generated Dataset v1 remains ignored under `datasets/`; its local frozen manifest,
dataset card, audits, and file hashes are authoritative for the generated files.

## Task 8 Git baselines

| Task | Commit | Annotated tag | Tag object |
|---|---|---|---|
| 8.0 | `543cddabb7a37dbcadd3874ac39204fdd3afb803` | `task-8.0-behavioral-dataset-foundation` | `ed2884fddf360384b675ce919af87fcd134e6ce3` |
| 8.1 | `04d64d72e265243fe2df4134d5bcf2878b412cdb` | `task-8.1-behavioral-benchmark` | `508860e246e48f745588395f4257757ca0cd879d` |
| 8.1.1 | `1a72cd87c6ef306a7a645ce99d7458c10c0f95a2` | `task-8.1.1-consumer-readiness` | `29ab9febc26a8a0a7d1b462525f0a2fbd54602d4` |
| 8.2 | `8252199a6b5677bac307f19c9bd8dc4f5c5211ba` | `task-8.2-anomaly-model-baselines` | `884d407793797ff6a8fa3d3b9987ce49db19d50f` |
| 8.3 | `ae341941a55fc091d63d8be9649cf1d509af70aa` | `task-8.3-rule-ml-hybrid-evaluation` | `b1eda94c4449841eab18a9a6e6208f2b3e140693` |

## Task 8.2 anomaly-model provenance

| Field | Frozen value |
|---|---|
| Configuration | `tools/behavioral-dataset/configs/ml-baseline-v1.yaml` |
| Configuration hash | `c40e0814d10cd0569985c950788fdffcfb51ef1e39a3401068dcd0bd21c2abba` |
| Selection | `tools/behavioral-dataset/configs/ml-selection-v1.json` |
| Authoritative result | `tools/behavioral-dataset/results/task-8.2-scorecard.json` |
| Registry rows / selected rows | `171` / `135` |
| Registry hash | `82db471286cf9fed54f1535dd270067ac1c7b2f021c908e63342305dadc1d5aa` |
| Experiment execution Git SHA | `1a72cd87c6ef306a7a645ce99d7458c10c0f95a2` |
| Final baseline Git SHA | `8252199a6b5677bac307f19c9bd8dc4f5c5211ba` |
| Frozen reference | Source h6 Isolation Forest, `sklearn-isolation-forest-v1` |
| Seeds | `82001`, `82002`, `82003`, `82004`, `82005` |
| Fit / calibration | `TRAIN_BENIGN` / `VALIDATION_BENIGN` only |

The execution SHA records the repository state used to produce the experiment; the
later baseline SHA is the commit that added the reviewed results and implementation.

### Frozen Source h6 Isolation Forest 1% artifacts

| Seed | Threshold | Scaler hash | Score artifact hash |
|---:|---:|---|---|
| 82001 | `0.5758492350578308` | `7b92e22001b847798d333fcbe5bd1e8e41384adb0ede7879d2727ef2083cdd6a` | `e8f7714ef9cbeb066edbd8227ed432f5bd920c312a100befc24e455d3d657f32` |
| 82002 | `0.5995396375656128` | `853c76a58a12b01e8f938c95f1cf1b2850e549ce93d0b7712ee6fe469a940d2e` | `1ad6fe7ef92b3137ae1fcb6bf3f4d56101973d3b509c89e2ca7f7c6fa8dc1f09` |
| 82003 | `0.6031220555305481` | `5a246c8acc23ea2b41446a6bdf3663af4c6fc388e433004b2cd91b6f4e7e8b66` | `9b999f0a1e0209a1f96537c042a120ab37235a91b7dc95d59370113a47997fea` |
| 82004 | `0.6034154891967773` | `f7849729cff70636b8ee7713c889f6c900f69b57f0ab1767a8793076ff935ab6` | `c1a5a2bad32ac5699a05050c8434e5bc4aeafe8a97985c1a2fed8f609c687d35` |
| 82005 | `0.5782970786094666` | `e71f5c6c16a075995c2727b7edeb444a0c05d086d8d0a5396d01ba17055c25be` | `4778f3dfba868327fb4b7fc3e1eb5cf1abf4421f66dba80ad33f9fe85e777928` |

## Task 8.3 operational evaluation

| Field | Frozen value |
|---|---|
| Configuration | `tools/behavioral-dataset/configs/operational-evaluation-v1.yaml` |
| Configuration hash | `65285952e16e6144914192d3af96f426e8deb83e389864f11ef2a3f52dd7c894` |
| Authoritative result | `tools/behavioral-dataset/results/task-8.3-operational-evaluation.json` |
| Result hash | `5835f5823dc3512e9fd01ce3e4037925b31d4af8884d63fe700aaf9956d293cf` |
| Evaluation input Git SHA | `8252199a6b5677bac307f19c9bd8dc4f5c5211ba` |
| Rule version | `credential-stuffing-rule-detector:1` |
| Rule configuration hash | `b4efa9569906516488d44729bd09ba98af67d1642fa083ceaaf81127c1cff5ad` |
| Common universe | Task 8.2 Tenant h6 `(tenant_id, window_end)` opportunities |
| TEST tuning | `false` |
| H5 / H6 / H7 | `SUPPORTED` / `SUPPORTED` / `NOT_SUPPORTED` |

The Task 8.3 JSON is the authority for all detailed metrics, calibration records,
per-seed direction flags, factor tables, and hard-negative results. The generated
Markdown is a presentation of that JSON.

## Integrity boundary

Task 8.4 does not copy, regenerate, or alter Dataset v1, model checkpoints, scalers,
score files, or Task 8.2/8.3 result JSON. The ignored `.ml-artifacts` directory is
local replay material; hashes above provide content identity without tracking those
generated files.
