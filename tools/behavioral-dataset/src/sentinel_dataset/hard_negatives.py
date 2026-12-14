from collections.abc import Sequence
from datetime import datetime, timedelta

from .benchmark_models import HardNegativeEpisode
from .config import SimulationConfig
from .generator import authentication_event
from .identities import derived_seed, deterministic_uuid, rng
from .models import EpisodeKind, SourceKind, SourceProfile, TenantProfile, UserProfile

SCENARIOS = (
    "HN1_LARGE_MORNING_SURGE",
    "HN2_SHARED_NAT_WITH_MISTAKES",
    "HN3_PASSWORD_RESET_WAVE",
    "HN4_REMOTE_DIVERSITY_SURGE",
    "HN5_HIGH_ACTIVITY_ELEVATED_MISTAKE_DAY",
)


def generate_hard_negative(
    config: SimulationConfig,
    scenario_id: str,
    tenant: TenantProfile,
    users: Sequence[UserProfile],
    sources: Sequence[SourceProfile],
    start: datetime,
    background_id: str,
    episode_index: int,
    root_seed: int,
) -> HardNegativeEpisode:
    if scenario_id not in SCENARIOS:
        raise ValueError(f"unknown hard-negative scenario: {scenario_id}")
    generation_seed = derived_seed(root_seed, scenario_id, background_id, episode_index)
    random = rng(generation_seed, "hard-negative")
    episode_id = deterministic_uuid(
        config.dataset_version, "hard-negative", scenario_id, background_id, generation_seed
    )
    shared = next(source for source in sources if source.kind == SourceKind.SHARED_OFFICE_NAT)
    remote = [source for source in sources if source.kind != SourceKind.SHARED_OFFICE_NAT]
    available = remote or [shared]
    specs: list[tuple[float, int, SourceProfile, str]] = []
    if scenario_id == "HN1_LARGE_MORNING_SURGE":
        for index in range(min(len(users), random.randint(14, 18))):
            specs.append((random.uniform(5, 500), index, shared, "SUCCESS"))
    elif scenario_id == "HN2_SHARED_NAT_WITH_MISTAKES":
        for index in range(min(len(users), 5)):
            specs.extend(((index * 45.0, index, shared, "FAILURE"), (index * 45.0 + 20, index, shared, "SUCCESS")))
    elif scenario_id == "HN3_PASSWORD_RESET_WAVE":
        for index in range(min(len(users), 6)):
            source = available[index % len(available)]
            specs.extend(((index * 70.0, index, source, "FAILURE"), (index * 70.0 + 35, index, source, "SUCCESS")))
    elif scenario_id == "HN4_REMOTE_DIVERSITY_SURGE":
        for index, source in enumerate(available[: min(10, len(available))]):
            specs.append((random.uniform(5, 900), index % len(users), source, "SUCCESS"))
    else:
        for index in range(min(len(users), 12)):
            source = available[index % len(available)]
            failure = index % 4 == 0
            specs.append((index * 110.0 + random.uniform(0, 40), index, source, "FAILURE" if failure else "SUCCESS"))
            if failure:
                specs.append((index * 110.0 + random.uniform(45, 90), index, source, "SUCCESS"))
    episode_kinds = {
        "HN1_LARGE_MORNING_SURGE": EpisodeKind.MORNING_LOGIN_BURST,
        "HN2_SHARED_NAT_WITH_MISTAKES": EpisodeKind.PASSWORD_MISTAKE,
        "HN3_PASSWORD_RESET_WAVE": EpisodeKind.PASSWORD_MISTAKE,
        "HN4_REMOTE_DIVERSITY_SURGE": EpisodeKind.REMOTE_SOURCE_ACTIVITY,
        "HN5_HIGH_ACTIVITY_ELEVATED_MISTAKE_DAY": EpisodeKind.HIGH_ACTIVITY_PERIOD,
    }
    episode_kind = episode_kinds[scenario_id]
    events = tuple(
        authentication_event(
            config,
            tenant,
            users[user_index % len(users)],
            source,
            start + timedelta(seconds=offset),
            result,
            episode_kind,
            ("hard-negative", episode_id, index),
        )
        for index, (offset, user_index, source, result) in enumerate(
            sorted(specs, key=lambda item: item[0])
        )
    )
    return HardNegativeEpisode(
        episode_id=episode_id,
        background_id=background_id,
        tenant_id=tenant.tenant_id,
        scenario_id=scenario_id,
        start=start,
        end=max(event.occurred_at for event in events),
        generation_seed=generation_seed,
        events=events,
    )
