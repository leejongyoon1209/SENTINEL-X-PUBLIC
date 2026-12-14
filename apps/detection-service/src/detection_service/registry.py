from typing import Protocol


class Detector(Protocol):
    @property
    def name(self) -> str: ...


class DetectorRegistry:
    def __init__(self) -> None:
        self._detectors: dict[str, Detector] = {}

    def register(self, detector: Detector) -> None:
        self._detectors[detector.name] = detector

    def names(self) -> tuple[str, ...]:
        return tuple(self._detectors)
