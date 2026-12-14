from datetime import datetime, timedelta

from feature_service.models import FeatureSnapshot, SourceFeatures, TenantFeatures

from .config import SimulationConfig
from .models import TenantProfile


def _window(timestamp: datetime, minutes: int) -> datetime:
    return timestamp.replace(second=0, microsecond=0) - timedelta(
        minutes=timestamp.minute % minutes
    )


def build_feature_grids(
    config: SimulationConfig,
    tenants: list[TenantProfile],
    snapshots: list[FeatureSnapshot],
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Build dense tenant grids and bounded active-segment source grids.

    A source receives a new segment after more than two hours of inactivity. This
    preserves explicit NO_ACTIVITY context without filling multi-day dormant gaps.
    """

    interval = timedelta(minutes=config.feature_window_minutes)
    start = _window(config.simulation_start, config.feature_window_minutes)
    end = config.simulation_start + timedelta(days=config.days)
    latest_tenant: dict[tuple[str, datetime], FeatureSnapshot] = {}
    latest_source: dict[tuple[str, str, datetime], FeatureSnapshot] = {}
    for snapshot in snapshots:
        window = _window(snapshot.occurred_at, config.feature_window_minutes)
        tenant = str(snapshot.tenant_id)
        source = str(snapshot.source_ip)
        latest_tenant[(tenant, window)] = snapshot
        latest_source[(tenant, source, window)] = snapshot

    empty_tenant = TenantFeatures(
        tenant_auth_attempt_count_5m=0,
        tenant_failed_login_count_5m=0,
        tenant_successful_login_count_5m=0,
        tenant_unique_failed_accounts_5m=0,
        tenant_unique_failure_sources_5m=0,
        tenant_failure_rate_5m=0,
    ).model_dump()
    tenant_rows: list[dict[str, object]] = []
    for profile in tenants:
        cursor = start
        while cursor < end:
            snapshot = latest_tenant.get((str(profile.tenant_id), cursor))
            tenant_rows.append(
                {
                    "tenant_id": str(profile.tenant_id),
                    "window_start": cursor,
                    "data_state": "OBSERVED" if snapshot else "NO_ACTIVITY",
                    **(snapshot.tenant_features.model_dump() if snapshot else empty_tenant),
                }
            )
            cursor += interval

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
    source_rows: list[dict[str, object]] = []
    for (tenant, source), observed in sorted(grouped.items()):
        ordered = sorted(set(observed))
        segments: list[tuple[datetime, datetime]] = []
        segment_start = ordered[0]
        previous = ordered[0]
        for window in ordered[1:]:
            if window - previous > timedelta(hours=2):
                segments.append((segment_start, previous + timedelta(hours=2)))
                segment_start = window
            previous = window
        segments.append((segment_start, previous + timedelta(hours=2)))
        for segment_start, segment_end in segments:
            cursor = segment_start
            while cursor <= segment_end:
                snapshot = latest_source.get((tenant, source, cursor))
                source_rows.append(
                    {
                        "tenant_id": tenant,
                        "source_ip": source,
                        "window_start": cursor,
                        "data_state": "OBSERVED" if snapshot else "NO_ACTIVITY",
                        **(snapshot.source_features.model_dump() if snapshot else empty_source),
                    }
                )
                cursor += interval
    return source_rows, tenant_rows
