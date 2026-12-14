import json
from pathlib import Path
from typing import cast

import pyarrow.parquet as pq
import pytest
import yaml

from sentinel_dataset import builder
from sentinel_dataset.builder import build, hash_value
from sentinel_dataset.config import SimulationConfig
from sentinel_dataset.pipeline import PipelineResult, process_events


def _write_inputs(root: Path, config: SimulationConfig) -> Path:
    root.mkdir()
    config_path = root / "fixture.yaml"
    config_path.write_text(yaml.safe_dump(config.model_dump(mode="json")), encoding="utf-8")
    (root / "provenance.yaml").write_text(
        "classification: SIMULATION_PRIOR\nbenchmark_eligible: false\n", encoding="utf-8"
    )
    return config_path


def test_config_hash_is_key_order_independent() -> None:
    assert hash_value({"a": 1, "b": 2}) == hash_value({"b": 2, "a": 1})


def test_manifest_dense_grid_and_fingerprint_are_reproducible(
    tmp_path: Path, fixture_config: SimulationConfig
) -> None:
    repository = Path(__file__).parents[3]
    first_config = _write_inputs(tmp_path / "first-config", fixture_config)
    second_config = _write_inputs(tmp_path / "second-config", fixture_config)
    first = build(first_config, tmp_path / "first-output", repository)
    second = build(second_config, tmp_path / "second-output", repository)
    first_manifest = json.loads((first / "manifest.json").read_text(encoding="utf-8"))
    second_manifest = json.loads((second / "manifest.json").read_text(encoding="utf-8"))
    assert first_manifest["status"] == "COMPLETE"
    assert first_manifest["dataset_fingerprint"] == second_manifest["dataset_fingerprint"]
    assert first_manifest["generation_config_hash"] == second_manifest["generation_config_hash"]
    tenant_table = pq.read_table(  # type: ignore[no-untyped-call]
        first / "processed" / "tenant-features.parquet"
    )
    assert tenant_table.num_rows == 3 * 24 * 12
    assert {"OBSERVED", "NO_ACTIVITY"} == set(tenant_table.column("data_state").to_pylist())
    rows = cast(list[dict[str, object]], tenant_table.to_pylist())
    no_activity = [row for row in rows if row["data_state"] == "NO_ACTIVITY"]
    assert {row["tenant_auth_attempt_count_5m"] for row in no_activity} == {0}


def test_existing_output_is_not_overwritten(
    tmp_path: Path, fixture_config: SimulationConfig
) -> None:
    repository = Path(__file__).parents[3]
    config_path = _write_inputs(tmp_path / "config", fixture_config)
    output = tmp_path / "output"
    build(config_path, output, repository)
    with pytest.raises(FileExistsError):
        build(config_path, output, repository)


def test_partial_generation_is_retained_but_never_marked_complete(
    tmp_path: Path, fixture_config: SimulationConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = Path(__file__).parents[3]
    config_path = _write_inputs(tmp_path / "config", fixture_config)
    def incomplete(events: list[dict[str, object]]) -> PipelineResult:
        result = process_events(events)
        return PipelineResult(result.snapshots[:-1], result.invalid_events, result.skipped_events)

    monkeypatch.setattr(builder, "process_events", incomplete)
    with pytest.raises(RuntimeError, match="dataset validation failed"):
        build(config_path, tmp_path / "output", repository)
    incomplete_runs = list((tmp_path / "output").glob("*.generating"))
    assert len(incomplete_runs) == 1
    manifest = json.loads((incomplete_runs[0] / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "FAILED"
