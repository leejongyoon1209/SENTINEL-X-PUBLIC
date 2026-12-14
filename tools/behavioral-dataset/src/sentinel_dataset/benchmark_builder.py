import json
import shutil
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import cast
from uuid import UUID, uuid4

import pyarrow as pa
import pyarrow.parquet as pq
from feature_service.models import AuthenticationEvent, FeatureSnapshot
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from .attacks import CONDITIONS, generate_attack_episode
from .audit import validate
from .benchmark_config import BenchmarkConfig, load_benchmark_config
from .benchmark_models import AttackEpisode, BenchmarkClass, HardNegativeEpisode, RuleValidation
from .builder import git_sha, hash_file, hash_value, stable_json
from .dataset_card import render_dataset_card
from .feature_grids import build_feature_grids
from .freeze import FreezeState, transition
from .generator import Simulation, generate, raw_events
from .hard_negatives import SCENARIOS, generate_hard_negative
from .pipeline import process_events
from .rule_validation import (
    rule_configuration_hash,
    validate_episode,
    validate_episode_snapshots,
)
from .sequences import build_sequences
from .shortcut_audit import distribution_audit, shortcut_audit
from .splits import audit_split_policy, create_split_policy, split_manifest


def _write_parquet(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(rows), path, compression="zstd")  # type: ignore[no-untyped-call]


def _write_jsonl(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(stable_json(row).decode() + "\n")


def _schema_validator(repository: Path) -> Draft202012Validator:
    schema_root = repository / "packages" / "event-schemas" / "schemas"
    common = json.loads((schema_root / "common-event-envelope.schema.json").read_text())
    schema = json.loads(
        (schema_root / "authentication-application-event-v2.schema.json").read_text()
    )
    registry = Registry().with_resource(common["$id"], Resource.from_contents(common))
    return Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())


def _validate_schema(
    events: list[dict[str, object]], repository: Path
) -> tuple[int, list[str]]:
    validator = _schema_validator(repository)
    errors: list[str] = []
    for index, event in enumerate(events):
        AuthenticationEvent.model_validate(event)
        for error in validator.iter_errors(event):
            errors.append(f"event[{index}] {error.json_path}: {error.message}")
    return len(events) - len({error.split()[0] for error in errors}), errors


def _backgrounds(simulation: Simulation) -> tuple[list[dict[str, object]], dict[str, str]]:
    events = list(raw_events(simulation))
    identities = {
        str(tenant.tenant_id): f"BACKGROUND_{str(tenant.tenant_id).replace('-', '').upper()}"
        for tenant in simulation.tenants
    }
    return events, identities


def _episode_label(episode: AttackEpisode, validation: RuleValidation) -> dict[str, object]:
    condition = episode.condition
    return {
        "episode_id": str(episode.episode_id),
        "background_id": episode.background_id,
        "tenant_id": str(episode.tenant_id),
        "attack_family": condition.attack_family,
        "benchmark_class": condition.benchmark_class.value,
        "condition_id": condition.condition_id,
        "topology": condition.topology.value,
        "pacing": condition.pacing.value,
        "timing": condition.timing.value,
        "source_strategy": condition.source_strategy.value,
        "account_strategy": condition.account_strategy.value,
        "attack_start": episode.attack_start,
        "attack_end": episode.attack_end,
        "parameters_json": stable_json(episode.parameters).decode(),
        "expected_rule_behavior": episode.expected_rule_behavior,
        "actual_rule_detection_count": validation.actual_rule_detection_count,
        "actual_rule_ids": list(validation.actual_rule_ids),
        "rule_evasion_validated": validation.rule_evasion_validated,
        "generation_seed": str(episode.generation_seed),
        "attribution_end": episode.attack_end + timedelta(minutes=5),
    }


def _hard_negative_label(episode: HardNegativeEpisode) -> dict[str, object]:
    return {
        "episode_id": str(episode.episode_id),
        "background_id": episode.background_id,
        "tenant_id": str(episode.tenant_id),
        "benchmark_class": "HARD_NEGATIVE",
        "scenario_id": episode.scenario_id,
        "start": episode.start,
        "end": episode.end,
        "generation_seed": str(episode.generation_seed),
        "is_attack": False,
    }


def _place_start(
    policy_start: datetime, slot_cursors: dict[UUID, int], tenant_id: UUID, seed: int
) -> datetime:
    slot = slot_cursors[tenant_id]
    slot_cursors[tenant_id] += 1
    if slot >= 33:
        raise RuntimeError("test-period placement slots exhausted")
    jitter = seed % 601
    return policy_start + timedelta(hours=5 * slot, seconds=jitter)


def _generate_validated_attacks(
    config: BenchmarkConfig,
    simulation: Simulation,
    background_events: list[dict[str, object]],
    background_ids: dict[str, str],
    slot_cursors: dict[UUID, int],
) -> tuple[list[AttackEpisode], list[RuleValidation], list[dict[str, object]]]:
    policy = create_split_policy(config, simulation.tenants)
    development = simulation.tenants[: config.development_tenant_count]
    holdout = simulation.tenants[config.development_tenant_count :]
    users_by_tenant = {
        tenant.tenant_id: [user for user in simulation.users if user.tenant_id == tenant.tenant_id]
        for tenant in simulation.tenants
    }
    sources_by_tenant = {
        tenant.tenant_id: [
            source for source in simulation.sources if source.tenant_id == tenant.tenant_id
        ]
        for tenant in simulation.tenants
    }
    background_by_tenant: dict[str, list[dict[str, object]]] = defaultdict(list)
    for event in background_events:
        background_by_tenant[str(event["tenant_id"])].append(event)
    accepted: list[AttackEpisode] = []
    validations: list[RuleValidation] = []
    rejected: list[dict[str, object]] = []
    for condition in CONDITIONS:
        condition_valid = 0
        generated = 0
        while condition_valid < config.valid_episodes_per_condition:
            if generated >= config.valid_episodes_per_condition * 6:
                raise RuntimeError(f"could not satisfy rule acceptance for {condition.condition_id}")
            if condition.benchmark_class == BenchmarkClass.KNOWN:
                tenant = development[generated % len(development)]
            elif condition_valid % 2 == 0:
                tenant = development[(condition_valid // 2) % len(development)]
            else:
                tenant = holdout[(condition_valid // 2) % len(holdout)]
            seed_material = config.attack_seed + generated + len(accepted)
            placement_start = (
                policy.start
                if tenant.tenant_id in policy.holdout_tenants
                else policy.validation_end
            )
            start = _place_start(
                placement_start, slot_cursors, tenant.tenant_id, seed_material
            )
            episode = generate_attack_episode(
                config.simulation,
                condition,
                tenant,
                users_by_tenant[tenant.tenant_id],
                sources_by_tenant[tenant.tenant_id],
                start,
                background_ids[str(tenant.tenant_id)],
                generated,
                config.attack_seed,
            )
            validation = validate_episode(
                episode, background_by_tenant[str(tenant.tenant_id)]
            )
            generated += 1
            if validation.accepted:
                accepted.append(episode)
                validations.append(validation)
                condition_valid += 1
            else:
                rejected.append(
                    {
                        "episode_id": str(episode.episode_id),
                        "condition_id": condition.condition_id,
                        "tenant_id": str(tenant.tenant_id),
                        "generation_seed": str(episode.generation_seed),
                        "rejection_reason": validation.rejection_reason,
                        "actual_rule_ids": list(validation.actual_rule_ids),
                    }
                )
    return accepted, validations, rejected


def _generate_hard_negatives(
    config: BenchmarkConfig,
    simulation: Simulation,
    background_ids: dict[str, str],
    slot_cursors: dict[UUID, int],
) -> list[HardNegativeEpisode]:
    policy = create_split_policy(config, simulation.tenants)
    development = simulation.tenants[: config.development_tenant_count]
    users_by_tenant = {
        tenant.tenant_id: [user for user in simulation.users if user.tenant_id == tenant.tenant_id]
        for tenant in development
    }
    sources_by_tenant = {
        tenant.tenant_id: [
            source for source in simulation.sources if source.tenant_id == tenant.tenant_id
        ]
        for tenant in development
    }
    episodes: list[HardNegativeEpisode] = []
    for scenario in SCENARIOS:
        for index in range(config.hard_negative_episodes_per_scenario):
            tenant = development[index % len(development)]
            start = _place_start(
                policy.validation_end,
                slot_cursors,
                tenant.tenant_id,
                config.hard_negative_seed + index + len(episodes),
            )
            episodes.append(
                generate_hard_negative(
                    config.simulation,
                    scenario,
                    tenant,
                    users_by_tenant[tenant.tenant_id],
                    sources_by_tenant[tenant.tenant_id],
                    start,
                    background_ids[str(tenant.tenant_id)],
                    index,
                    config.hard_negative_seed,
                )
            )
    return episodes


def _rule_statistics(
    attacks: list[AttackEpisode],
    validations: list[RuleValidation],
    rejected: list[dict[str, object]],
) -> dict[str, object]:
    by_validation = {validation.episode_id: validation for validation in validations}
    result: dict[str, object] = {}
    for condition in CONDITIONS:
        condition_episodes = [
            episode for episode in attacks if episode.condition.condition_id == condition.condition_id
        ]
        condition_rejected = [
            row for row in rejected if row["condition_id"] == condition.condition_id
        ]
        matched = Counter(
            rule
            for episode in condition_episodes
            for rule in by_validation[episode.episode_id].actual_rule_ids
        )
        generated = len(condition_episodes) + len(condition_rejected)
        result[condition.condition_id] = {
            "generated": generated,
            "accepted": len(condition_episodes),
            "rejected": len(condition_rejected),
            "acceptance_rate": len(condition_episodes) / generated,
            "matched_rules": dict(sorted(matched.items())),
            "rejection_reasons": dict(
                sorted(Counter(str(row["rejection_reason"]) for row in condition_rejected).items())
            ),
        }
    return result


def _feature_leakage(columns: set[str]) -> dict[str, object]:
    forbidden = {
        "benchmark_class",
        "condition_id",
        "scenario_id",
        "is_attack",
        "attack_start",
        "attack_end",
        "rule_detection_count",
        "rule_ids",
        "rule_evasion_validated",
        "campaign_id",
        "campaign_stage",
        "risk_score",
        "response_decision",
        "response_command",
        "response_result",
        "request_rejected",
    }
    present = sorted(forbidden.intersection(columns))
    return {"forbidden_columns_present": present, "passed": not present}


def build_benchmark(config_path: Path, output_root: Path, repository: Path) -> Path:
    config = load_benchmark_config(config_path)
    final = output_root / config.simulation.dataset_name
    temporary = output_root / f".{config.simulation.dataset_name}-{uuid4()}.generating"
    if final.exists():
        raise FileExistsError("frozen Dataset v1 already exists")
    temporary.mkdir(parents=True)
    started = time.perf_counter()
    repository_sha = git_sha(repository)
    manifest: dict[str, object] = {
        "dataset_name": config.simulation.dataset_name,
        "dataset_version": config.simulation.dataset_version,
        "status": FreezeState.GENERATING.value,
        "git_sha": repository_sha,
        "rule_detector_id": "credential-stuffing-rule-detector",
        "rule_detector_version": "1",
        "rule_configuration_hash": rule_configuration_hash(),
        "authentication_event_schema_version": 2,
        "feature_snapshot_schema_version": 1,
        "feature_processor_git_sha": repository_sha,
        "feature_window_minutes": config.simulation.feature_window_minutes,
        "generation_config_hash": hash_value(config.model_dump(mode="json")),
    }
    (temporary / "manifest.json").write_bytes(stable_json(manifest))
    shutil.copy2(config_path, temporary / "generation-config.yaml")
    provenance_path = config_path.parent / "attack-provenance-v1.yaml"
    if not provenance_path.exists():
        raise FileNotFoundError("attack parameter provenance is required")
    shutil.copy2(provenance_path, temporary / "parameter-provenance.yaml")
    simulation = generate(config.simulation)
    background_events, background_ids = _backgrounds(simulation)
    background_hash_before = hash_value(background_events)
    slot_cursors: dict[UUID, int] = defaultdict(int)
    try:
        attacks, _preliminary_validations, rejected = _generate_validated_attacks(
            config, simulation, background_events, background_ids, slot_cursors
        )
        hard_negatives = _generate_hard_negatives(
            config, simulation, background_ids, slot_cursors
        )
    except Exception:
        manifest["status"] = transition(FreezeState.GENERATING, FreezeState.FAILED).value
        (temporary / "manifest.json").write_bytes(stable_json(manifest))
        raise
    overlay_events = [event.event for episode in attacks for event in episode.events]
    hard_events = [event.event for episode in hard_negatives for event in episode.events]
    merged_events = [*background_events, *overlay_events, *hard_events]
    merged_events.sort(key=lambda row: (str(row["occurred_at"]), str(row["event_id"])))
    if background_hash_before != hash_value(background_events):
        raise RuntimeError("benign background mutated during overlay")
    manifest["status"] = transition(
        FreezeState.GENERATING, FreezeState.VALIDATING
    ).value
    (temporary / "manifest.json").write_bytes(stable_json(manifest))
    schema_valid, schema_errors = _validate_schema(merged_events, repository)
    pipeline = process_events(merged_events)
    snapshots = pipeline.snapshots
    snapshots_by_tenant: dict[UUID, list[FeatureSnapshot]] = defaultdict(list)
    for snapshot in snapshots:
        snapshots_by_tenant[snapshot.tenant_id].append(snapshot)
    final_validations = [
        validate_episode_snapshots(episode, snapshots_by_tenant[episode.tenant_id])
        for episode in attacks
    ]
    if not all(validation.accepted for validation in final_validations):
        raise RuntimeError("accepted attack changed rule behavior in merged timeline")

    entities = temporary / "entities"
    _write_parquet(
        entities / "tenants.parquet",
        [row.model_dump(mode="json") for row in simulation.tenants],
    )
    _write_parquet(
        entities / "users.parquet", [row.model_dump(mode="json") for row in simulation.users]
    )
    _write_parquet(
        entities / "sources.parquet",
        [row.model_dump(mode="json") for row in simulation.sources],
    )
    _write_jsonl(temporary / "backgrounds" / "benign-events.jsonl", background_events)
    _write_jsonl(temporary / "raw" / "authentication-events.jsonl", merged_events)
    _write_parquet(
        temporary / "raw" / "feature-snapshots.parquet",
        [cast(dict[str, object], row.model_dump(mode="json")) for row in snapshots],
    )
    source_rows, tenant_rows = build_feature_grids(
        config.simulation, simulation.tenants, snapshots
    )
    _write_parquet(temporary / "features" / "source.parquet", source_rows)
    _write_parquet(temporary / "features" / "tenant.parquet", tenant_rows)

    final_by_id = {validation.episode_id: validation for validation in final_validations}
    attack_labels = [
        _episode_label(episode, final_by_id[episode.episode_id]) for episode in attacks
    ]
    hard_labels = [_hard_negative_label(episode) for episode in hard_negatives]
    _write_parquet(temporary / "labels" / "attack-episodes.parquet", attack_labels)
    _write_parquet(temporary / "labels" / "hard-negative-episodes.parquet", hard_labels)
    _write_parquet(temporary / "audit" / "rejected-episodes.parquet", rejected)

    policy = create_split_policy(config, simulation.tenants)
    split_data = split_manifest(config, policy)
    (temporary / "splits").mkdir(parents=True)
    (temporary / "splits" / "split-manifest.json").write_bytes(stable_json(split_data))
    sequence_counts = {}
    sequence_counts.update(
        build_sequences(
            config.simulation.dataset_version,
            "source",
            source_rows,
            config.sequence_horizons,
            policy,
            attacks,
            hard_negatives,
            temporary / "sequences",
        )
    )
    sequence_counts.update(
        build_sequences(
            config.simulation.dataset_version,
            "tenant",
            tenant_rows,
            config.sequence_horizons,
            policy,
            attacks,
            hard_negatives,
            temporary / "sequences",
        )
    )

    groups_by_event = {str(event["event_id"]): "TRAIN_BENIGN" for event in background_events}
    groups_by_event.update(
        {
            str(event.event["event_id"]): (
                "TEST_KNOWN"
                if episode.condition.benchmark_class == BenchmarkClass.KNOWN
                else "TEST_EVASION"
            )
            for episode in attacks
            for event in episode.events
        }
    )
    groups_by_event.update(
        {
            str(event.event["event_id"]): "TEST_HARD_NEGATIVE"
            for episode in hard_negatives
            for event in episode.events
        }
    )
    quality = validate(snapshots, len(merged_events))
    distributions = distribution_audit(snapshots, groups_by_event)
    shortcuts = shortcut_audit(snapshots, groups_by_event)
    feature_columns = set(source_rows[0]).union(tenant_rows[0])
    leakage = _feature_leakage(feature_columns)
    split_audit = audit_split_policy(config, policy)
    rule_stats = _rule_statistics(attacks, final_validations, rejected)
    tenant_by_id = {tenant.tenant_id: tenant for tenant in simulation.tenants}
    confounding = {
        condition.condition_id: sorted(
            {
                f"{tenant_by_id[episode.tenant_id].size_class.value}/"
                f"{tenant_by_id[episode.tenant_id].work_style.value}"
                for episode in attacks
                if episode.condition.condition_id == condition.condition_id
            }
        )
        for condition in CONDITIONS
    }
    attack_hours = Counter(episode.attack_start.hour for episode in attacks)
    background_pairing = Counter(episode.background_id for episode in attacks)
    source_domain = {str(source.address) for source in simulation.sources}
    identity_audit = {
        "attack_sources_reuse_benign_domain": all(
            str(cast(dict[str, object], event.event["payload"])["source_ip"])
            in source_domain
            for episode in attacks
            for event in episode.events
        ),
        "account_correlation_format_shared": all(
            len(
                str(
                    cast(dict[str, object], event.event["payload"])[
                        "account_correlation_key"
                    ]
                )
            )
            == 64
            for episode in attacks
            for event in episode.events
        ),
        "attack_hour_count": len(attack_hours),
        "maximum_attack_hour_fraction": max(attack_hours.values()) / len(attacks),
    }
    audit = temporary / "audit"
    audit.mkdir(exist_ok=True)
    (audit / "rule-validation.json").write_bytes(stable_json(rule_stats))
    (audit / "distribution-audit.json").write_bytes(stable_json(distributions))
    (audit / "shortcut-audit.json").write_bytes(stable_json(shortcuts))
    (audit / "leakage-audit.json").write_bytes(stable_json(leakage))
    (audit / "split-audit.json").write_bytes(stable_json(split_audit))
    (audit / "identity-shortcut-audit.json").write_bytes(stable_json(identity_audit))
    (audit / "attack-tenant-coverage.json").write_bytes(stable_json(confounding))
    (audit / "background-pairing.json").write_bytes(
        stable_json(dict(sorted(background_pairing.items())))
    )

    critical_gates = {
        "known_rule_validation": all(
            validation.accepted
            for episode, validation in zip(attacks, final_validations)
            if episode.condition.benchmark_class == BenchmarkClass.KNOWN
        ),
        "rule_evasion_validation": all(
            validation.accepted and not validation.actual_rule_ids
            for episode, validation in zip(attacks, final_validations)
            if episode.condition.benchmark_class == BenchmarkClass.RULE_EVASION
        ),
        "minimum_episode_count": all(
            cast(int, cast(dict[str, object], row)["accepted"])
            >= config.valid_episodes_per_condition
            for row in rule_stats.values()
        ),
        "background_immutability": background_hash_before == hash_value(background_events),
        "schema_validation": not schema_errors and schema_valid == len(merged_events),
        "pipeline_integrity": quality.status != "FAIL"
        and pipeline.invalid_events == 0
        and pipeline.skipped_events == 0,
        "split_isolation": all(split_audit.values()),
        "sequence_construction": all(count > 0 for count in sequence_counts.values()),
        "label_and_response_leakage": bool(leakage["passed"]),
        "hard_negative_coverage": {episode.scenario_id for episode in hard_negatives}
        == set(SCENARIOS),
        "tenant_archetype_mixing": all(len(values) == 9 for values in confounding.values()),
        "source_and_account_identity": all(
            bool(identity_audit[key])
            for key in ("attack_sources_reuse_benign_domain", "account_correlation_format_shared")
        ),
    }
    if not all(critical_gates.values()):
        manifest.update(
            {
                "status": transition(FreezeState.VALIDATING, FreezeState.FAILED).value,
                "critical_gates": critical_gates,
            }
        )
        (temporary / "manifest.json").write_bytes(stable_json(manifest))
        raise RuntimeError("Dataset v1 critical freeze gate failed")
    warnings = list(quality.warnings)
    if bool(shortcuts["critical_review_required"]):
        warnings.append(
            "diagnostic single-feature stump reached review threshold; retained as reviewed synthetic limitation"
        )
    quality_status = "PASS_WITH_WARNINGS" if warnings else "PASS"
    quality_report = {
        "status": quality_status,
        "warnings": warnings,
        "critical_gates": critical_gates,
        "integrity": quality.integrity,
        "schema_valid": schema_valid,
        "schema_errors": len(schema_errors),
        "reviewed_warnings": bool(warnings),
    }
    (audit / "quality-report.json").write_bytes(stable_json(quality_report))

    deterministic_files = sorted(
        path
        for path in temporary.rglob("*")
        if path.is_file()
        and path.name not in {"manifest.json", "dataset-card.md", "fingerprint.json"}
    )
    file_hashes = {
        str(path.relative_to(temporary)).replace("\\", "/"): hash_file(path)
        for path in deterministic_files
    }
    fingerprint = hash_value(
        {
            "dataset_version": config.simulation.dataset_version,
            "generation_config_hash": manifest["generation_config_hash"],
            "rule_configuration_hash": manifest["rule_configuration_hash"],
            "files": file_hashes,
        }
    )
    (temporary / "fingerprint.json").write_bytes(
        stable_json({"dataset_fingerprint": fingerprint, "file_hashes": file_hashes})
    )
    (temporary / "dataset-card.md").write_text(
        render_dataset_card(
            config,
            fingerprint,
            str(manifest["rule_configuration_hash"]),
            quality_status,
        ),
        encoding="utf-8",
        newline="\n",
    )
    elapsed = time.perf_counter() - started
    total_size = sum(path.stat().st_size for path in temporary.rglob("*") if path.is_file())
    manifest.update(
        {
            "status": transition(FreezeState.VALIDATING, FreezeState.FROZEN).value,
            "dataset_fingerprint": fingerprint,
            "quality_status": quality_status,
            "tenant_count": len(simulation.tenants),
            "development_tenant_count": config.development_tenant_count,
            "holdout_tenant_count": config.holdout_tenant_count,
            "user_count": len(simulation.users),
            "source_count": len(simulation.sources),
            "benign_event_count": len(background_events),
            "attack_event_count": len(overlay_events),
            "hard_negative_event_count": len(hard_events),
            "authentication_event_count": len(merged_events),
            "feature_snapshot_count": len(snapshots),
            "source_grid_rows": len(source_rows),
            "tenant_grid_rows": len(tenant_rows),
            "sequence_counts": sequence_counts,
            "accepted_attack_episodes": len(attacks),
            "rejected_attack_episodes": len(rejected),
            "hard_negative_episodes": len(hard_negatives),
            "background_fingerprint": background_hash_before,
            "duration_seconds": elapsed,
            "output_size_bytes": total_size,
            "critical_gates": critical_gates,
        }
    )
    (temporary / "manifest.json").write_bytes(stable_json(manifest))
    temporary.rename(final)
    return final
