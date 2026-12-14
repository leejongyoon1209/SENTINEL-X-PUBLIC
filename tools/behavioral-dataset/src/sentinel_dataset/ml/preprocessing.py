import json
from dataclasses import dataclass
from hashlib import sha256

import numpy as np
import numpy.typing as npt

from .data import FloatArray


@dataclass(frozen=True)
class StandardScalerArtifact:
    feature_names: tuple[str, ...]
    mean: tuple[float, ...]
    scale: tuple[float, ...]
    fit_split: str
    fit_sequence_count: int

    @classmethod
    def fit(
        cls,
        values: FloatArray,
        feature_names: tuple[str, ...],
        *,
        fit_split: str,
    ) -> "StandardScalerArtifact":
        if fit_split != "TRAIN_BENIGN":
            raise ValueError("scaler may only be fit on TRAIN_BENIGN")
        if values.ndim != 3 or values.shape[2] != len(feature_names):
            raise ValueError("scaler input must be sequence x horizon x feature")
        flattened = values.reshape(-1, values.shape[-1]).astype(np.float64)
        mean = flattened.mean(axis=0)
        scale = flattened.std(axis=0)
        scale[scale < 1e-12] = 1.0
        return cls(
            feature_names=feature_names,
            mean=tuple(float(item) for item in mean),
            scale=tuple(float(item) for item in scale),
            fit_split=fit_split,
            fit_sequence_count=len(values),
        )

    def transform(self, values: FloatArray) -> FloatArray:
        mean = np.asarray(self.mean, dtype=np.float32)
        scale = np.asarray(self.scale, dtype=np.float32)
        transformed = (values - mean) / scale
        if not np.isfinite(transformed).all():
            raise ValueError("preprocessing produced non-finite model input")
        return transformed.astype(np.float32, copy=False)

    def payload(self) -> dict[str, object]:
        return {
            "feature_names": list(self.feature_names),
            "mean": list(self.mean),
            "scale": list(self.scale),
            "fit_split": self.fit_split,
            "fit_sequence_count": self.fit_sequence_count,
        }

    def canonical_json(self) -> str:
        return json.dumps(self.payload(), sort_keys=True, separators=(",", ":"))

    @property
    def artifact_hash(self) -> str:
        return sha256(self.canonical_json().encode("utf-8")).hexdigest()

    @classmethod
    def from_payload(cls, payload: dict[str, object]) -> "StandardScalerArtifact":
        feature_names = _list_value(payload, "feature_names")
        mean = _list_value(payload, "mean")
        scale = _list_value(payload, "scale")
        return cls(
            feature_names=tuple(str(value) for value in feature_names),
            mean=tuple(float(str(value)) for value in mean),
            scale=tuple(float(str(value)) for value in scale),
            fit_split=str(payload["fit_split"]),
            fit_sequence_count=int(str(payload["fit_sequence_count"])),
        )


def _list_value(payload: dict[str, object], key: str) -> list[object]:
    value = payload[key]
    if not isinstance(value, list):
        raise TypeError(f"scaler {key} must be a list")
    return value


def assert_deterministic_transform(
    scaler: StandardScalerArtifact, values: FloatArray
) -> npt.NDArray[np.bool_]:
    return np.equal(scaler.transform(values), scaler.transform(values))
