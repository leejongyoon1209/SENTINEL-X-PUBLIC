import json
import shutil
import subprocess
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import cast
from uuid import uuid4

import pyarrow as pa
import pyarrow.parquet as pq
import yaml
from feature_service.models import FeatureSnapshot, SourceFeatures, TenantFeatures

from .audit import validate
from .config import SimulationConfig, load_config
from .generator import Simulation, generate, raw_events
from .pipeline import process_events


def stable_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()


def hash_value(value: object) -> str:
    return sha256(stable_json(value)).hexdigest()


def hash_file(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def git_sha(repository: Path) -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repository, text=True).strip()


def _write_parquet(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(  # type: ignore[no-untyped-call]
        pa.Table.from_pylist(rows), path, compression="zstd"
    )


def _snapshot_row(snapshot: FeatureSnapshot) -> dict[str, object]:
    return cast(dict[str, object], snapshot.model_dump(mode="json"))


def _processed_rows(
    config: SimulationConfig,
    simulation: Simulation,
    snapshots: list[FeatureSnapshot],
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    minutes = config.feature_window_minutes
    interval = timedelta(minutes=minutes)
    start = config.simulation_start.replace(second=0, microsecond=0)
    start -= timedelta(minutes=start.minute % minutes)
    end = config.simulation_start + timedelta(days=config.days)
    latest_tenant: dict[tuple[str, datetime], FeatureSnapshot] = {}
    latest_source: dict[tuple[str, str, datetime], FeatureSnapshot] = {}
    for snapshot in snapshots:
        occurred = snapshot.occurred_at
        window = occurred.replace(second=0, microsecond=0) - timedelta(
            minutes=occurred.minute % minutes
        )
        tenant = str(snapshot.tenant_id)
        source = str(snapshot.source_ip)
        latest_tenant[(tenant, window)] = snapshot
        latest_source[(tenant, source, window)] = snapshot
    tenant_rows: list[dict[str, object]] = []
    empty_tenant = TenantFeatures(
        tenant_auth_attempt_count_5m=0,
        tenant_failed_login_count_5m=0,
        tenant_successful_login_count_5m=0,
        tenant_unique_failed_accounts_5m=0,
        tenant_unique_failure_sources_5m=0,
        tenant_failure_rate_5m=0,
    ).model_dump()
    for tenant_profile in simulation.tenants:
        cursor = start
        while cursor < end:
            snapshot = latest_tenant.get((str(tenant_profile.tenant_id), cursor))
            features = snapshot.tenant_features.model_dump() if snapshot else empty_tenant
            tenant_rows.append(
                {
                    "tenant_id": str(tenant_profile.tenant_id),
                    "window_start": cursor,
                    "data_state": "OBSERVED" if snapshot else "NO_ACTIVITY",
                    **features,
                }
            )
            cursor += interval
    source_rows: list[dict[str, object]] = []
    empty_source = SourceFeatures(
        auth_attempt_count_5m=0,
        failed_login_count_5m=0,
        successful_login_count_5m=0,
        unique_accounts_attempted_5m=0,
        unique_accounts_failed_5m=0,
        failure_rate_5m=0,
        attempt_velocity_5m=0,
    ).model_dump()
    grouped: dict[tuple[str, str], list[datetime]] = {}
    for tenant, source, window in latest_source:
        grouped.setdefault((tenant, source), []).append(window)
    for (tenant, source), windows in sorted(grouped.items()):
        cursor, last = min(windows), max(windows) + timedelta(hours=2)
        while cursor <= last:
            snapshot = latest_source.get((tenant, source, cursor))
            features = snapshot.source_features.model_dump() if snapshot else empty_source
            source_rows.append(
                {
                    "tenant_id": tenant,
                    "source_ip": source,
                    "window_start": cursor,
                    "data_state": "OBSERVED" if snapshot else "NO_ACTIVITY",
                    **features,
                }
            )
            cursor += interval
    return source_rows, tenant_rows


def build(config_path: Path, output_root: Path, repository: Path) -> Path:
    config = load_config(config_path)
    run_id = str(uuid4())
    final = output_root / config.dataset_name
    temporary = output_root / f".{config.dataset_name}-{run_id}.generating"
    if final.exists() or temporary.exists():
        raise FileExistsError("dataset output already exists")
    temporary.mkdir(parents=True)
    started = time.perf_counter()
    manifest: dict[str, object] = {
        "dataset_name": config.dataset_name,
        "dataset_version": config.dataset_version,
        "run_id": run_id,
        "status": "GENERATING",
        "generator_version": "0.1.0",
        "git_sha": git_sha(repository),
        "generation_config_hash": hash_value(config.model_dump(mode="json")),
        "dataset_seed": config.seed,
        "simulation_start": config.simulation_start.astimezone(UTC).isoformat(),
        "simulation_end": (config.simulation_start + timedelta(days=config.days))
        .astimezone(UTC)
        .isoformat(),
        "feature_schema_version": 1,
        "feature_window_minutes": config.feature_window_minutes,
        "generation_mode": "OFFLINE_CANONICAL_PROCESSOR",
        "kafka_topics": ["sentinel.app.security", "sentinel.features.entity"],
    }
    (temporary / "manifest.json").write_bytes(stable_json(manifest))
    shutil.copy2(config_path, temporary / "generation-config.yaml")
    simulation = generate(config)
    events = list(raw_events(simulation))
    pipeline = process_events(events)
    snapshots = pipeline.snapshots
    entities = temporary / "entities"
    _write_parquet(
        entities / "tenants.parquet",
        [row.model_dump(mode="json") for row in simulation.tenants],
    )
    _write_parquet(
        entities / "users.parquet",
        [row.model_dump(mode="json") for row in simulation.users],
    )
    _write_parquet(
        entities / "sources.parquet",
        [row.model_dump(mode="json") for row in simulation.sources],
    )
    raw = temporary / "raw"
    raw.mkdir()
    with (raw / "authentication-events.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
        for event in events:
            stream.write(stable_json(event).decode() + "\n")
    _write_parquet(raw / "feature-snapshots.parquet", [_snapshot_row(row) for row in snapshots])
    source_rows, tenant_rows = _processed_rows(config, simulation, list(snapshots))
    processed = temporary / "processed"
    _write_parquet(processed / "source-features.parquet", source_rows)
    _write_parquet(processed / "tenant-features.parquet", tenant_rows)
    quality = validate(snapshots, len(events))
    audit = temporary / "audit"
    audit.mkdir()
    (audit / "integrity.json").write_bytes(stable_json(quality.integrity))
    (audit / "distributions.json").write_bytes(stable_json(quality.distributions))
    coverage = Counter(event.episode.value for event in simulation.events)
    coverage.update(tenant.size_class.value for tenant in simulation.tenants)
    coverage.update(tenant.work_style.value for tenant in simulation.tenants)
    (audit / "quality-report.json").write_bytes(
        stable_json(
            {
                "status": quality.status,
                "warnings": quality.warnings,
                "coverage": dict(sorted(coverage.items())),
            }
        )
    )
    elapsed = time.perf_counter() - started
    manifest.update(
        {
            "status": "COMPLETE" if quality.status != "FAIL" else "FAILED",
            "tenant_count": len(simulation.tenants),
            "user_count": len(simulation.users),
            "source_count": len(simulation.sources),
            "authentication_event_count": len(events),
            "feature_snapshot_count": len(snapshots),
            "duration_seconds": elapsed,
            "events_per_second": len(events) / elapsed if elapsed else 0,
            "quality_status": quality.status,
        }
    )
    provenance = yaml.safe_load(
        (config_path.parent / "provenance.yaml").read_text(encoding="utf-8")
    )
    (temporary / "provenance.json").write_bytes(stable_json(provenance))
    output_hashes = {
        str(path.relative_to(temporary)): hash_file(path)
        for path in sorted(processed.glob("*.parquet"))
    }
    manifest["processed_file_hashes"] = output_hashes
    manifest["dataset_fingerprint"] = hash_value(
        {
            "dataset_version": config.dataset_version,
            "generation_config_hash": manifest["generation_config_hash"],
            "processed_file_hashes": output_hashes,
        }
    )
    (temporary / "manifest.json").write_bytes(stable_json(manifest))
    if manifest["status"] != "COMPLETE":
        raise RuntimeError("dataset validation failed; incomplete run retained for audit")
    temporary.rename(final)
    return final
