from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address

from .config import SimulationConfig, WorkStyle
from .identities import deterministic_uuid, rng, synthetic_correlation
from .models import (
    DailyTenantState,
    EpisodeKind,
    GeneratedEvent,
    SourceKind,
    SourceProfile,
    TenantProfile,
    UserProfile,
)


@dataclass(frozen=True)
class Simulation:
    tenants: list[TenantProfile]
    users: list[UserProfile]
    sources: list[SourceProfile]
    daily_states: list[DailyTenantState]
    events: list[GeneratedEvent]


def _bounded_address(index: int) -> IPv4Address:
    prefixes = ("192.0.2", "198.51.100", "203.0.113")
    if not 1 <= index <= 254 * len(prefixes):
        raise ValueError("documentation address pool exhausted")
    pool_index, host_index = divmod(index - 1, 254)
    return IPv4Address(f"{prefixes[pool_index]}.{host_index + 1}")


def _event(
    config: SimulationConfig,
    tenant: TenantProfile,
    user: UserProfile,
    source: SourceProfile,
    occurred_at: datetime,
    result: str,
    episode: EpisodeKind,
    identity_parts: tuple[object, ...],
) -> GeneratedEvent:
    event_id = deterministic_uuid(
        config.dataset_version, "event", tenant.tenant_id, user.user_id, *identity_parts
    )
    success = result == "SUCCESS"
    session = deterministic_uuid(config.dataset_version, "session", event_id) if success else None
    raw: dict[str, object] = {
        "event_id": str(event_id),
        "event_type": "AUTHENTICATION_SUCCESS" if success else "AUTHENTICATION_FAILURE",
        "schema_name": "nexus.authentication.application-event",
        "schema_version": 2,
        "occurred_at": occurred_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "ingested_at": occurred_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "request_id": f"dataset-{event_id}",
        "trace_id": None,
        "session_id": str(session) if session else None,
        "user_id": str(user.user_id) if success else None,
        "tenant_id": str(tenant.tenant_id),
        "entity_id": None,
        "campaign_id": None,
        "source_service": "nexus-hr",
        "environment": "lab",
        "payload": {
            "account_correlation_key_version": "v1",
            "account_correlation_key": synthetic_correlation(
                config.dataset_version, tenant.tenant_id, user.user_id
            ),
            "source_ip": str(source.address),
            "authentication_result": result,
            "failure_category": None if success else "BAD_CREDENTIALS",
            "http_method": "POST",
            "http_route": "/api/v1/auth/login",
            **({"role": "EMPLOYEE"} if success else {}),
        },
    }
    return GeneratedEvent(episode=episode, event=raw, occurred_at=occurred_at)


def _profiles(
    config: SimulationConfig,
) -> tuple[list[TenantProfile], list[UserProfile], list[SourceProfile]]:
    tenants: list[TenantProfile] = []
    users: list[UserProfile] = []
    sources: list[SourceProfile] = []
    address_index = 1
    for tenant_index, plan in enumerate(config.tenants):
        tenant_id = deterministic_uuid(config.dataset_version, "tenant", plan.name)
        profile_rng = rng(config.seed, "tenant", plan.name)
        tenant = TenantProfile(
            tenant_id=tenant_id,
            name=plan.name,
            size_class=plan.size_class,
            work_style=plan.work_style,
            user_count=plan.user_count,
            timezone=plan.timezone,
            morning_hour=profile_rng.randint(7, 10),
        )
        tenants.append(tenant)
        shared = SourceProfile(
            source_id=deterministic_uuid(config.dataset_version, "source", tenant_id, "shared"),
            tenant_id=tenant_id,
            kind=SourceKind.SHARED_OFFICE_NAT,
            address=_bounded_address(address_index),
        )
        address_index += 1
        sources.append(shared)
        for user_index in range(plan.user_count):
            user_rng = rng(config.seed, "tenant", plan.name, "user", user_index)
            user_id = deterministic_uuid(config.dataset_version, "user", tenant_id, user_index)
            users.append(
                UserProfile(
                    user_id=user_id,
                    tenant_id=tenant_id,
                    activity_level=user_rng.uniform(0.7, 1.3),
                    usual_login_minute=tenant.morning_hour * 60 + user_rng.randint(-45, 75),
                    login_time_variance_minutes=user_rng.randint(8, 70),
                    daily_login_probability=user_rng.uniform(*config.daily_login_probability),
                    password_mistake_probability=user_rng.uniform(
                        *config.password_mistake_probability
                    ),
                )
            )
            remote_source_allowed = (
                config.max_remote_sources_per_tenant is None
                or sum(
                    source.tenant_id == tenant_id
                    and source.kind != SourceKind.SHARED_OFFICE_NAT
                    for source in sources
                )
                < config.max_remote_sources_per_tenant
            )
            if remote_source_allowed and (
                plan.work_style != WorkStyle.OFFICE_CENTRIC or user_index % 5 == 0
            ):
                kind = (
                    SourceKind.STABLE_REMOTE if user_index % 2 == 0 else SourceKind.EPHEMERAL_REMOTE
                )
                sources.append(
                    SourceProfile(
                        source_id=deterministic_uuid(
                            config.dataset_version, "source", tenant_id, user_index
                        ),
                        tenant_id=tenant_id,
                        kind=kind,
                        address=_bounded_address(address_index),
                    )
                )
                address_index += 1
    return tenants, users, sources


def generate(config: SimulationConfig) -> Simulation:
    tenants, users, sources = _profiles(config)
    source_by_tenant = {
        tenant.tenant_id: [source for source in sources if source.tenant_id == tenant.tenant_id]
        for tenant in tenants
    }
    daily_states: list[DailyTenantState] = []
    events: list[GeneratedEvent] = []
    for tenant in tenants:
        tenant_users = [user for user in users if user.tenant_id == tenant.tenant_id]
        tenant_sources = source_by_tenant[tenant.tenant_id]
        shared = next(
            source for source in tenant_sources if source.kind == SourceKind.SHARED_OFFICE_NAT
        )
        remote = [
            source for source in tenant_sources if source.kind != SourceKind.SHARED_OFFICE_NAT
        ]
        for day_index in range(config.days):
            day_rng = rng(config.seed, "day", tenant.tenant_id, day_index)
            weekend = (config.simulation_start + timedelta(days=day_index)).weekday() >= 5
            state = DailyTenantState(
                tenant_id=tenant.tenant_id,
                day_index=day_index,
                activity_multiplier=max(
                    0.5, day_rng.uniform(0.75, 1.25) * (0.65 if weekend else 1)
                ),
                mistake_multiplier=day_rng.uniform(0.75, 1.25),
                remote_multiplier=day_rng.uniform(0.75, 1.25),
                time_shift_minutes=day_rng.randint(-35, 35),
            )
            daily_states.append(state)
            high_activity = day_rng.random() < 0.18
            for user_index, user in enumerate(tenant_users):
                user_rng = rng(config.seed, "episode", tenant.tenant_id, day_index, user.user_id)
                probability = min(1.0, user.daily_login_probability * state.activity_multiplier)
                if user_rng.random() > probability:
                    continue
                minute = int(
                    user_rng.gauss(user.usual_login_minute, user.login_time_variance_minutes)
                )
                minute = max(0, min(1439, minute + state.time_shift_minutes))
                timing_rng = rng(
                    config.seed,
                    "timing-second",
                    tenant.tenant_id,
                    day_index,
                    user.user_id,
                )
                occurred = config.simulation_start + timedelta(
                    days=day_index,
                    minutes=minute,
                    seconds=timing_rng.randint(0, 59),
                )
                use_remote = remote and (
                    tenant.work_style == WorkStyle.REMOTE_CENTRIC
                    or (tenant.work_style == WorkStyle.HYBRID and user_rng.random() < 0.55)
                    or user_rng.random() < 0.12 * state.remote_multiplier
                )
                source = remote[user_index % len(remote)] if use_remote else shared
                base_kind = EpisodeKind.ORDINARY_LOGIN
                if use_remote:
                    base_kind = EpisodeKind.REMOTE_SOURCE_ACTIVITY
                elif user_index % 3 == 0:
                    base_kind = EpisodeKind.SHARED_NAT_ACTIVITY
                if tenant.morning_hour * 60 - 30 <= minute <= tenant.morning_hour * 60 + 90:
                    base_kind = EpisodeKind.MORNING_LOGIN_BURST
                if high_activity:
                    base_kind = EpisodeKind.HIGH_ACTIVITY_PERIOD
                mistake = user_rng.random() < min(
                    0.5, user.password_mistake_probability * state.mistake_multiplier
                )
                if mistake:
                    events.append(
                        _event(
                            config,
                            tenant,
                            user,
                            source,
                            occurred,
                            "FAILURE",
                            EpisodeKind.PASSWORD_MISTAKE,
                            (day_index, "password-mistake", 0),
                        )
                    )
                    occurred += timedelta(seconds=user_rng.randint(12, 90))
                    if user_rng.random() < 0.15:
                        events.append(
                            _event(
                                config,
                                tenant,
                                user,
                                source,
                                occurred,
                                "FAILURE",
                                EpisodeKind.PASSWORD_MISTAKE,
                                (day_index, "password-mistake", 1),
                            )
                        )
                        occurred += timedelta(seconds=user_rng.randint(15, 90))
                    events.append(
                        _event(
                            config,
                            tenant,
                            user,
                            source,
                            occurred,
                            "SUCCESS",
                            EpisodeKind.SUCCESS_AFTER_MISTAKE,
                            (day_index, "success-after-mistake"),
                        )
                    )
                else:
                    events.append(
                        _event(
                            config,
                            tenant,
                            user,
                            source,
                            occurred,
                            "SUCCESS",
                            base_kind,
                            (day_index, "primary-success"),
                        )
                    )
                if high_activity and user_rng.random() < 0.35:
                    events.append(
                        _event(
                            config,
                            tenant,
                            user,
                            source,
                            occurred + timedelta(hours=user_rng.randint(2, 7)),
                            "SUCCESS",
                            EpisodeKind.HIGH_ACTIVITY_PERIOD,
                            (day_index, "secondary-success"),
                        )
                    )
    events.sort(key=lambda item: (item.occurred_at, str(item.event["event_id"])))
    return Simulation(tenants, users, sources, daily_states, events)


def raw_events(simulation: Simulation) -> Iterator[dict[str, object]]:
    return (generated.event for generated in simulation.events)


def authentication_event(
    config: SimulationConfig,
    tenant: TenantProfile,
    user: UserProfile,
    source: SourceProfile,
    occurred_at: datetime,
    result: str,
    episode: EpisodeKind,
    identity_parts: tuple[object, ...],
) -> GeneratedEvent:
    """Create one canonical event with the same identity domain as benign generation."""

    return _event(
        config,
        tenant,
        user,
        source,
        occurred_at,
        result,
        episode,
        identity_parts,
    )
