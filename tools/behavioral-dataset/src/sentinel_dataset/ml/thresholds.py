from dataclasses import dataclass

import numpy as np

from .data import FloatArray


@dataclass(frozen=True)
class CalibratedThreshold:
    requested_fpr: float
    threshold: float
    observed_validation_fpr: float
    calibration_split: str = "VALIDATION_BENIGN"
    method: str = "empirical_higher_quantile"


def calibrate_benign_quantiles(
    validation_scores: FloatArray,
    operating_fprs: tuple[float, ...],
    *,
    split: str = "VALIDATION_BENIGN",
) -> tuple[CalibratedThreshold, ...]:
    if split != "VALIDATION_BENIGN":
        raise ValueError("anomaly thresholds may only use benign validation scores")
    if len(validation_scores) == 0 or not np.isfinite(validation_scores).all():
        raise ValueError("threshold calibration requires finite benign validation scores")
    calibrated: list[CalibratedThreshold] = []
    for requested in operating_fprs:
        if not 0 < requested < 1:
            raise ValueError("requested FPR must be between zero and one")
        threshold = float(np.quantile(validation_scores, 1.0 - requested, method="higher"))
        observed = float(np.mean(validation_scores >= threshold))
        calibrated.append(
            CalibratedThreshold(
                requested_fpr=requested,
                threshold=threshold,
                observed_validation_fpr=observed,
            )
        )
    return tuple(calibrated)
