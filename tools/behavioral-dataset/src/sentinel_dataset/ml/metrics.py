from dataclasses import asdict, dataclass

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from .data import FloatArray


@dataclass(frozen=True)
class SequenceMetrics:
    count: int
    positives: int
    alerts: int
    precision: float | None
    recall: float | None
    f1: float | None
    fpr: float | None
    auprc: float | None
    auroc: float | None
    false_alerts_per_1000_sequences: float
    single_class: bool

    def payload(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class EpisodeMetrics:
    episode_count: int
    detected_episodes: int
    episode_detection_rate: float
    missed_episode_rate: float
    mean_detection_delay_seconds: float | None
    median_detection_delay_seconds: float | None

    def payload(self) -> dict[str, object]:
        return asdict(self)


def sequence_metrics(
    labels: np.ndarray[tuple[int], np.dtype[np.int64]],
    scores: FloatArray,
    threshold: float,
) -> SequenceMetrics:
    if labels.shape != scores.shape:
        raise ValueError("labels and scores must have the same shape")
    if len(labels) == 0:
        raise ValueError("metrics require at least one sequence")
    predictions = (scores >= threshold).astype(np.int64)
    positives = int(labels.sum())
    negatives = len(labels) - positives
    false_alerts = int(np.sum((predictions == 1) & (labels == 0)))
    single_class = positives == 0 or negatives == 0
    precision = (
        float(precision_score(labels, predictions, zero_division=0)) if positives else None
    )
    recall = float(recall_score(labels, predictions, zero_division=0)) if positives else None
    f1 = float(f1_score(labels, predictions, zero_division=0)) if positives else None
    fpr = false_alerts / negatives if negatives else None
    auprc = float(average_precision_score(labels, scores)) if not single_class else None
    auroc = float(roc_auc_score(labels, scores)) if not single_class else None
    return SequenceMetrics(
        count=len(labels),
        positives=positives,
        alerts=int(predictions.sum()),
        precision=precision,
        recall=recall,
        f1=f1,
        fpr=fpr,
        auprc=auprc,
        auroc=auroc,
        false_alerts_per_1000_sequences=false_alerts * 1000.0 / len(labels),
        single_class=single_class,
    )


def episode_metrics(
    episode_ids: np.ndarray[tuple[int], np.dtype[np.object_]],
    detection_delays_seconds: FloatArray,
    scores: FloatArray,
    threshold: float,
) -> EpisodeMetrics:
    if not (len(episode_ids) == len(detection_delays_seconds) == len(scores)):
        raise ValueError("episode metric arrays must remain aligned")
    valid = np.asarray([value is not None for value in episode_ids], dtype=bool)
    unique = sorted({str(value) for value in episode_ids[valid]})
    delays: list[float] = []
    detected = 0
    for episode_id in unique:
        episode_mask = np.asarray(
            [str(value) == episode_id for value in episode_ids], dtype=bool
        )
        alert_indexes = np.flatnonzero(episode_mask & (scores >= threshold))
        if len(alert_indexes):
            detected += 1
            delays.append(float(np.min(detection_delays_seconds[alert_indexes])))
    total = len(unique)
    return EpisodeMetrics(
        episode_count=total,
        detected_episodes=detected,
        episode_detection_rate=detected / total if total else 0.0,
        missed_episode_rate=(total - detected) / total if total else 0.0,
        mean_detection_delay_seconds=float(np.mean(delays)) if delays else None,
        median_detection_delay_seconds=float(np.median(delays)) if delays else None,
    )
