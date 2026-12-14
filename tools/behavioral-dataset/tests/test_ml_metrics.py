import numpy as np

from sentinel_dataset.ml.metrics import episode_metrics, sequence_metrics
from sentinel_dataset.ml.registry import ResultRow


def test_sequence_metrics_do_not_use_point_adjustment() -> None:
    labels = np.asarray([0, 0, 1, 1], dtype=np.int64)
    scores = np.asarray([0.1, 0.9, 0.8, 0.2], dtype=np.float32)
    metrics = sequence_metrics(labels, scores, 0.5)
    assert metrics.alerts == 2
    assert metrics.recall == 0.5
    assert metrics.fpr == 0.5
    assert metrics.auprc is not None


def test_episode_detection_rate_and_delay_use_first_real_alert() -> None:
    episode_ids = np.asarray(["a", "a", "b", "b"], dtype=object)
    delays = np.asarray([0.0, 300.0, 0.0, 300.0], dtype=np.float32)
    scores = np.asarray([0.1, 0.8, 0.2, 0.3], dtype=np.float32)
    metrics = episode_metrics(episode_ids, delays, scores, 0.5)
    assert metrics.episode_count == 2
    assert metrics.detected_episodes == 1
    assert metrics.episode_detection_rate == 0.5
    assert metrics.mean_detection_delay_seconds == 300.0


def test_result_row_hash_retains_view_horizon_seed_provenance() -> None:
    row = ResultRow(
        provenance={"view": "source", "horizon": 12, "seed": 82001},
        calibration={"split": "VALIDATION_BENIGN"},
        metrics={"TEST_A": {"fpr": 0.01}},
        performance={"latency_ms": 0.2},
        explanation={"kind": "behavioral_deviation"},
    )
    restored = ResultRow(
        provenance=row.provenance,
        calibration=row.calibration,
        metrics=row.metrics,
        performance=row.performance,
        explanation=row.explanation,
    )
    assert row.row_hash == restored.row_hash
