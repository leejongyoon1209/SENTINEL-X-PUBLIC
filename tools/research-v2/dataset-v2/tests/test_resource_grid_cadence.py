"""Explicit synthetic cadence/validator controls; never official observations."""
from copy import deepcopy
from datetime import datetime, timedelta, UTC
from types import SimpleNamespace

import pytest

from sentinel_dataset_v2.canonical import format_utc
from sentinel_dataset_v2.local_asof_grid_coverage import GridLocalAsOfCoverage as LocalAsOfCoverage
from sentinel_dataset_v2.resource_cadence import (
    GRID_MODE, GRID_SCHEDULE, GRID_VERSION, cadence_anchor, completed_grid_valid,
)
from sentinel_dataset_v2.sealed import AssemblyError

T0 = datetime(2026, 11, 21, tzinfo=UTC)


def metadata():
    return {"version": GRID_VERSION, "schedule": GRID_SCHEDULE,
            "cadence_mode": GRID_MODE, "cadence_anchor_at": format_utc(T0), "cadence_seconds": 10}


def sampler():
    ops = []
    for i in range(6):
        due = T0+timedelta(seconds=i*10)
        ops.append({"sequence":i+1,"due_at":format_utc(due),
                    "finished_at":format_utc(due+timedelta(milliseconds=60)),
                    "completed_at":format_utc(due+timedelta(milliseconds=90)),
                    "known_at":format_utc(due+timedelta(milliseconds=110)),
                    "outcome":"OBSERVED","event_hash":f"{i+1:064x}","native_ref":"a"*64})
    return {"slot":{"source":"SYSTEM_RESOURCE","start":format_utc(T0),
                    "end":format_utc(T0+timedelta(minutes=1))},
            "captured_at":format_utc(T0+timedelta(seconds=55)),
            "data":{"schedule":GRID_SCHEDULE,"cadence_seconds":10,"cadence_mode":GRID_MODE,
                    "cadence_anchor_at":format_utc(T0),"previous_due_at":format_utc(T0-timedelta(seconds=10)),
                    "previous_completed_at":format_utc(T0-timedelta(milliseconds=9910)),
                    "next_due":format_utc(T0+timedelta(seconds=60)),"opportunities":ops,"native_ref":"b"*64}}


def check(record):
    verifier = object.__new__(LocalAsOfCoverage)
    verifier.admission = SimpleNamespace(sampler_schedule=GRID_SCHEDULE)
    verifier._check_sampler(record)


def test_grid_does_not_accumulate_completion_cost_over_a_full_hour():
    meta = metadata()
    for i in range(360):
        due = T0+timedelta(seconds=i*10)
        row = {**meta,"due_at":format_utc(due),
               "completed_at":format_utc(due+timedelta(milliseconds=90)),
               "next_due":format_utc(due+timedelta(seconds=10))}
        assert completed_grid_valid(row,cadence_anchor(row))
    assert due == T0+timedelta(seconds=3590)


def test_actual_local_asof_sampler_validator_accepts_complete_grid():
    check(sampler())


@pytest.mark.parametrize("kind",["missing","late","early","wrong_anchor","fixed_delay_disguised"])
def test_actual_sampler_validator_rejects_bad_grid(kind):
    row = sampler()
    if kind == "missing":
        del row["data"]["opportunities"][2]
    elif kind == "late":
        row["data"]["opportunities"][2]["completed_at"] = format_utc(T0+timedelta(seconds=30.1))
        row["data"]["opportunities"][2]["known_at"] = format_utc(T0+timedelta(seconds=30.2))
    elif kind == "early":
        row["data"]["opportunities"][1]["finished_at"] = format_utc(T0+timedelta(seconds=9))
    elif kind == "wrong_anchor":
        row["data"]["cadence_anchor_at"] = format_utc(T0+timedelta(seconds=1))
    else:
        row["data"]["next_due"] = format_utc(T0+timedelta(seconds=60.09))
    with pytest.raises(AssemblyError):
        check(row)


def test_legacy_binding_is_distinct_and_unchanged():
    assert cadence_anchor({"version":"local-resource-schedule-v1","schedule":"legacy-delay"}) is None
    with pytest.raises(AssemblyError):
        cadence_anchor({"version":"local-resource-schedule-v1","schedule":GRID_SCHEDULE})


def test_overrun_is_not_a_valid_catch_up_completion():
    row = {**metadata(),"due_at":format_utc(T0),"completed_at":format_utc(T0+timedelta(seconds=10)),
           "next_due":format_utc(T0+timedelta(seconds=10))}
    assert not completed_grid_valid(row,T0)


def test_unknown_grid_version_and_zero_period_are_rejected():
    for changes in ({"version":"local-resource-schedule-v3"},{"cadence_seconds":0},{"cadence_seconds":True}):
        with pytest.raises(AssemblyError):
            cadence_anchor({**metadata(),**changes})
