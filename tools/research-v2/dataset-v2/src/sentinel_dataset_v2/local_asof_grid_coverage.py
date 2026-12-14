"""Explicit v2 grid support; the frozen v1 reader remains byte-for-byte intact."""
from .canonical import parse_utc
from .local_asof_coverage import LocalAsOfCoverage, _keys, _hash
from .resource_cadence import GRID_SCHEDULE, GRID_MODE, PERIOD
from .sealed import require


class GridLocalAsOfCoverage(LocalAsOfCoverage):
    def _check_sampler(self, record):
        data = record["data"]
        if data.get("cadence_mode") != GRID_MODE:
            return super()._check_sampler(record)
        _keys(data, "schedule cadence_seconds previous_completed_at next_due opportunities native_ref "
                    "cadence_mode cadence_anchor_at previous_due_at")
        require(record["slot"]["source"] == "SYSTEM_RESOURCE"
                and data["schedule"] == self.admission.sampler_schedule == GRID_SCHEDULE
                and type(data["cadence_seconds"]) is int and data["cadence_seconds"] == 10
                and _hash(data["native_ref"]), "LOCAL_ASOF_SAMPLER")
        anchor = parse_utc(data["cadence_anchor_at"])
        previous_due = parse_utc(data["previous_due_at"])
        previous_end = parse_utc(data["previous_completed_at"])
        start, end = (parse_utc(record["slot"][key]) for key in ("start", "end"))
        require(anchor.second == anchor.microsecond == 0
                and (previous_due-anchor) % PERIOD == PERIOD*0
                and previous_due <= previous_end < previous_due+PERIOD
                and previous_end < start and previous_due < start <= previous_due+PERIOD,
                "LOCAL_ASOF_SAMPLER_ANCHOR")
        last_seq = None
        for opportunity in data["opportunities"]:
            _keys(opportunity, "sequence due_at finished_at completed_at known_at outcome event_hash native_ref")
            due, finished, completed, known = (parse_utc(opportunity[key])
                                             for key in ("due_at", "finished_at", "completed_at", "known_at"))
            require(type(opportunity["sequence"]) is int and opportunity["sequence"] > 0
                    and (last_seq is None or opportunity["sequence"] == last_seq+1)
                    and start <= due < end and due == previous_due+PERIOD
                    and due <= finished <= completed < due+PERIOD
                    and completed <= known <= parse_utc(record["captured_at"])
                    and opportunity["outcome"] in {"OBSERVED", "FAILED", "PENDING"}
                    and _hash(opportunity["native_ref"]), "LOCAL_ASOF_SAMPLER_OPPORTUNITY")
            require(_hash(opportunity["event_hash"]) if opportunity["outcome"] == "OBSERVED"
                    else opportunity["event_hash"] is None, "LOCAL_ASOF_SAMPLER_EVENT")
            previous_due, last_seq = due, opportunity["sequence"]
        require(parse_utc(data["next_due"]) == previous_due+PERIOD, "LOCAL_ASOF_SAMPLER_NEXT")
