from collections.abc import Sequence
from datetime import datetime, timedelta

from .benchmark_models import (
    AccountStrategy,
    AttackCondition,
    AttackEpisode,
    BenchmarkClass,
    Pacing,
    SourceStrategy,
    Timing,
    Topology,
)
from .config import SimulationConfig
from .generator import authentication_event
from .identities import derived_seed, deterministic_uuid, rng
from .models import EpisodeKind, SourceProfile, TenantProfile, UserProfile

CONDITIONS = (
    AttackCondition(
        condition_id="K1_KNOWN_CONCENTRATED",
        attack_family="KNOWN_CONCENTRATED",
        benchmark_class=BenchmarkClass.KNOWN,
        topology=Topology.CONCENTRATED,
        pacing=Pacing.BURST_REST,
        timing=Timing.JITTERED,
        source_strategy=SourceStrategy.STABLE,
        account_strategy=AccountStrategy.BROAD_ROTATION,
        expected_rule_id="CREDENTIAL_STUFFING_CONCENTRATED_V1",
        blind_spot="production concentrated-rule sanity control",
        parameter_provenance="SYSTEM_CONTRACT",
    ),
    AttackCondition(
        condition_id="K2_KNOWN_DISTRIBUTED",
        attack_family="KNOWN_DISTRIBUTED",
        benchmark_class=BenchmarkClass.KNOWN,
        topology=Topology.DISTRIBUTED,
        pacing=Pacing.BURST_REST,
        timing=Timing.JITTERED,
        source_strategy=SourceStrategy.ROTATING,
        account_strategy=AccountStrategy.BROAD_ROTATION,
        expected_rule_id="CREDENTIAL_STUFFING_DISTRIBUTED_V1",
        blind_spot="production distributed-rule sanity control",
        parameter_provenance="SYSTEM_CONTRACT",
    ),
    AttackCondition(
        condition_id="K3_KNOWN_SUCCESS_TRANSITION",
        attack_family="KNOWN_SUCCESS_TRANSITION",
        benchmark_class=BenchmarkClass.KNOWN,
        topology=Topology.CONCENTRATED,
        pacing=Pacing.BURST_REST,
        timing=Timing.JITTERED,
        source_strategy=SourceStrategy.STABLE,
        account_strategy=AccountStrategy.PARTIAL_REVISIT,
        expected_rule_id="CREDENTIAL_STUFFING_SUCCESS_TRANSITION_V1",
        blind_spot="production success-transition sanity control",
        parameter_provenance="SYSTEM_CONTRACT",
    ),
    AttackCondition(
        condition_id="E1_LOW_AND_SLOW_CONCENTRATED",
        attack_family="LOW_AND_SLOW",
        benchmark_class=BenchmarkClass.RULE_EVASION,
        topology=Topology.CONCENTRATED,
        pacing=Pacing.CONTINUOUS_LOW_RATE,
        timing=Timing.REGULAR,
        source_strategy=SourceStrategy.STABLE,
        account_strategy=AccountStrategy.BROAD_ROTATION,
        expected_rule_id=None,
        blind_spot="single-source persistence below short-window volume",
        parameter_provenance="RESEARCH_DESIGN",
    ),
    AttackCondition(
        condition_id="E2_DISTRIBUTED_LOW_VOLUME",
        attack_family="DISTRIBUTED_LOW_VOLUME",
        benchmark_class=BenchmarkClass.RULE_EVASION,
        topology=Topology.DISTRIBUTED,
        pacing=Pacing.CONTINUOUS_LOW_RATE,
        timing=Timing.REGULAR,
        source_strategy=SourceStrategy.ROTATING,
        account_strategy=AccountStrategy.BROAD_ROTATION,
        expected_rule_id=None,
        blind_spot="tenant-wide persistence below aggregate threshold",
        parameter_provenance="RESEARCH_DESIGN",
    ),
    AttackCondition(
        condition_id="E3_BURST_AND_REST",
        attack_family="BURST_AND_REST",
        benchmark_class=BenchmarkClass.RULE_EVASION,
        topology=Topology.CONCENTRATED,
        pacing=Pacing.BURST_REST,
        timing=Timing.JITTERED,
        source_strategy=SourceStrategy.STABLE,
        account_strategy=AccountStrategy.PARTIAL_REVISIT,
        expected_rule_id=None,
        blind_spot="temporal discontinuity around fixed windows",
        parameter_provenance="SIMULATION_PRIOR",
    ),
    AttackCondition(
        condition_id="E4_JITTERED_SLOW",
        attack_family="JITTERED_SLOW",
        benchmark_class=BenchmarkClass.RULE_EVASION,
        topology=Topology.CONCENTRATED,
        pacing=Pacing.CONTINUOUS_LOW_RATE,
        timing=Timing.JITTERED,
        source_strategy=SourceStrategy.STABLE,
        account_strategy=AccountStrategy.BROAD_ROTATION,
        expected_rule_id=None,
        blind_spot="bounded irregular persistence without periodic shortcut",
        parameter_provenance="SIMULATION_PRIOR",
    ),
    AttackCondition(
        condition_id="E5_SOURCE_ROTATION",
        attack_family="SOURCE_ROTATION",
        benchmark_class=BenchmarkClass.RULE_EVASION,
        topology=Topology.DISTRIBUTED,
        pacing=Pacing.CONTINUOUS_LOW_RATE,
        timing=Timing.REGULAR,
        source_strategy=SourceStrategy.ROTATING,
        account_strategy=AccountStrategy.BROAD_ROTATION,
        expected_rule_id=None,
        blind_spot="weak source persistence with coordinated tenant structure",
        parameter_provenance="RESEARCH_DESIGN",
    ),
    AttackCondition(
        condition_id="E6_COMPOUND_EVASION",
        attack_family="COMPOUND_EVASION",
        benchmark_class=BenchmarkClass.RULE_EVASION,
        topology=Topology.DISTRIBUTED,
        pacing=Pacing.CONTINUOUS_LOW_RATE,
        timing=Timing.JITTERED,
        source_strategy=SourceStrategy.ROTATING,
        account_strategy=AccountStrategy.PARTIAL_REVISIT,
        expected_rule_id=None,
        blind_spot="representative compound dilution, jitter, and rotation",
        parameter_provenance="RESEARCH_DESIGN",
    ),
)


def _offsets(condition_id: str, seed: int) -> tuple[list[float], int, int]:
    random = rng(seed, "attack-timing")
    if condition_id == "K1_KNOWN_CONCENTRATED":
        count = random.randint(14, 17)
        return sorted(random.uniform(5, 235) for _ in range(count)), 1, count
    if condition_id == "K2_KNOWN_DISTRIBUTED":
        count = random.randint(35, 40)
        return sorted(random.uniform(5, 235) for _ in range(count)), random.randint(5, 8), count
    if condition_id == "K3_KNOWN_SUCCESS_TRANSITION":
        failures = random.randint(9, 11)
        return [float(index * 18 + 5) for index in range(failures)] + [230.0], 1, failures
    if condition_id == "E1_LOW_AND_SLOW_CONCENTRATED":
        duration = random.randint(60, 80) * 60
        per_window = random.randint(2, 3)
        regular_offsets = [
            window + ((index + 1) * 300 / (per_window + 1))
            for window in range(0, duration, 300)
            for index in range(per_window)
        ]
        return regular_offsets, 1, per_window
    if condition_id == "E2_DISTRIBUTED_LOW_VOLUME":
        duration = random.randint(90, 140) * 60
        source_count = random.randint(3, 6)
        per_window = random.randint(8, 12)
        return [
            window + ((index + 1) * 300 / (per_window + 1))
            for window in range(0, duration, 300)
            for index in range(per_window)
        ], source_count, per_window
    if condition_id == "E3_BURST_AND_REST":
        burst_offsets: list[float] = []
        burst_cursor = 0
        for _ in range(random.randint(3, 5)):
            count = random.randint(4, 10)
            burst_seconds = random.randint(300, 600)
            burst_offsets.extend(
                burst_cursor + random.uniform(5, burst_seconds) for _ in range(count)
            )
            burst_cursor += burst_seconds + random.randint(10, 30) * 60
        return sorted(burst_offsets), random.randint(1, 3), max(4, len(burst_offsets))
    if condition_id == "E4_JITTERED_SLOW":
        duration = random.randint(60, 120) * 60
        jittered_offsets: list[float] = []
        jittered_cursor = float(random.randint(20, 120))
        while jittered_cursor < duration:
            jittered_offsets.append(jittered_cursor)
            jittered_cursor += min(
                240.0, max(45.0, random.gammavariate(2.0, 55.0))
            )
        return jittered_offsets, 1, len(jittered_offsets)
    if condition_id == "E5_SOURCE_ROTATION":
        duration = random.randint(60, 120) * 60
        source_count = random.randint(5, 10)
        per_window = random.randint(8, 14)
        return [
            window + ((index + 1) * 300 / (per_window + 1))
            for window in range(0, duration, 300)
            for index in range(per_window)
        ], source_count, per_window
    duration = random.randint(90, 140) * 60
    source_count = random.randint(6, 10)
    compound_offsets: list[float] = []
    compound_cursor = float(random.randint(20, 90))
    while compound_cursor < duration:
        compound_offsets.append(compound_cursor)
        compound_cursor += random.uniform(24, 55)
    return compound_offsets, source_count, len(compound_offsets)


def generate_attack_episode(
    config: SimulationConfig,
    condition: AttackCondition,
    tenant: TenantProfile,
    users: Sequence[UserProfile],
    sources: Sequence[SourceProfile],
    start: datetime,
    background_id: str,
    episode_index: int,
    root_seed: int,
) -> AttackEpisode:
    if not users or not sources:
        raise ValueError("attack generation requires tenant users and sources")
    generation_seed = derived_seed(
        root_seed, config.dataset_version, condition.condition_id, background_id, episode_index
    )
    offsets, requested_sources, per_window = _offsets(condition.condition_id, generation_seed)
    selected_sources = list(sources[: min(requested_sources, len(sources))])
    episode_id = deterministic_uuid(
        config.dataset_version,
        "attack",
        condition.condition_id,
        background_id,
        generation_seed,
        episode_index,
    )
    events = []
    failure_count = len(offsets)
    for index, offset in enumerate(offsets):
        success = condition.condition_id == "K3_KNOWN_SUCCESS_TRANSITION" and index == len(offsets) - 1
        if success:
            user = users[0]
        else:
            user = users[index % len(users)]
        source = selected_sources[index % len(selected_sources)]
        events.append(
            authentication_event(
                config,
                tenant,
                user,
                source,
                start + timedelta(seconds=offset),
                "SUCCESS" if success else "FAILURE",
                EpisodeKind.SUCCESS_AFTER_MISTAKE
                if success
                else EpisodeKind.PASSWORD_MISTAKE,
                ("attack", episode_id, index),
            )
        )
    end = max(event.occurred_at for event in events)
    return AttackEpisode(
        episode_id=episode_id,
        background_id=background_id,
        tenant_id=tenant.tenant_id,
        condition=condition,
        attack_start=start,
        attack_end=end,
        parameters={
            "duration_seconds": int((end - start).total_seconds()),
            "source_count": len(selected_sources),
            "event_count": len(events),
            "failure_count": failure_count - int(condition.condition_id == "K3_KNOWN_SUCCESS_TRANSITION"),
            "nominal_events_per_window": per_window,
        },
        expected_rule_behavior=(
            f"MUST_MATCH:{condition.expected_rule_id}"
            if condition.expected_rule_id
            else "MUST_MATCH_NO_CREDENTIAL_STUFFING_RULE"
        ),
        generation_seed=generation_seed,
        episode_index=episode_index,
        events=tuple(events),
    )
