"""Explicit Resource cadence versions; recorded times never become planned times."""
from datetime import timedelta

from .canonical import parse_utc
from .sealed import require

GRID_SCHEDULE = "r2-resource-grid-10s-v2"
GRID_VERSION = "local-resource-schedule-v2"
GRID_MODE = "ANCHORED_FIXED_RATE"
PERIOD = timedelta(seconds=10)
GRID_FIELDS = frozenset(("cadence_mode", "cadence_anchor_at", "cadence_seconds"))


def cadence_anchor(data):
    """Validate the native binding and return the grid anchor, or legacy None."""
    version = data.get("version")
    if version == "local-resource-schedule-v1":
        require(data.get("schedule") != GRID_SCHEDULE and not GRID_FIELDS.intersection(data),
                "LOCAL_SCHEDULER_CADENCE_VERSION")
        return None
    require(version == GRID_VERSION and data.get("schedule") == GRID_SCHEDULE
            and data.get("cadence_mode") == GRID_MODE
            and type(data.get("cadence_seconds")) is int and data["cadence_seconds"] == 10,
            "LOCAL_SCHEDULER_CADENCE_VERSION")
    anchor = parse_utc(data["cadence_anchor_at"])
    require(anchor.second == 0 and anchor.microsecond == 0, "LOCAL_SCHEDULER_GRID_ANCHOR")
    return anchor


def completed_grid_valid(data, anchor):
    """A late/overrunning invocation is not a successful catch-up sample."""
    due, completed, following = (parse_utc(data[k]) for k in ("due_at", "completed_at", "next_due"))
    return ((due-anchor) % PERIOD == timedelta(0)
            and due <= completed < due+PERIOD and following == due+PERIOD)
