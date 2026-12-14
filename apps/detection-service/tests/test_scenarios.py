import pytest

from detection_service.detector import CredentialStuffingDetector
from detection_service.models import DetectionVariant
from detection_service.processor import DetectionProcessor

from .support import NOW, load_scenario, scenario_snapshots, settings

EXPECTED = {
    "normal-login.yaml": ("CS-NORMAL-001", 0, {}),
    "password-mistake.yaml": ("CS-MISTAKE-001", 0, {}),
    "concentrated-stuffing.yaml": (
        "CS-STUFFING-001",
        25,
        {DetectionVariant.CONCENTRATED: 25},
    ),
    "distributed-low-rate.yaml": (
        "CS-DISTRIBUTED-001",
        31,
        {DetectionVariant.DISTRIBUTED: 27, DetectionVariant.SUCCESS_TRANSITION: 4},
    ),
    "stuffing-success.yaml": (
        "CS-SUCCESS-001",
        13,
        {DetectionVariant.CONCENTRATED: 12, DetectionVariant.SUCCESS_TRANSITION: 1},
    ),
}


@pytest.mark.parametrize("filename", EXPECTED)
def test_complete_task_2_scenario_detection_counts(filename: str) -> None:
    scenario_id, expected_count, expected_variants = EXPECTED[filename]
    scenario = load_scenario(filename)
    assert scenario["scenario_id"] == scenario_id
    processor = DetectionProcessor(CredentialStuffingDetector(settings()))
    detections = [
        outcome.detection
        for raw in scenario_snapshots(scenario)
        if (outcome := processor.process(raw, NOW)).detection is not None
    ]
    assert len(detections) == expected_count
    actual_variants = {
        variant: sum(detection.detection_variant == variant for detection in detections)
        for variant in DetectionVariant
        if any(detection.detection_variant == variant for detection in detections)
    }
    assert actual_variants == expected_variants
