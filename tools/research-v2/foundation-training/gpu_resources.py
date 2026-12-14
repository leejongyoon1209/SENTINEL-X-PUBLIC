"""Owner-only read-only Slurm discovery; never allocates, submits or probes GPUs."""
from __future__ import annotations

import argparse
from decimal import Decimal, ROUND_CEILING, ROUND_FLOOR
import json
import re
import subprocess
import sys
from typing import Any

PARTITION = "debug_ce_ugrad"
ACCOUNT = "ugrad_ce"
HISTORICAL = {"moana-y1": "owner-verified RTX3090 job143167; not current hardware proof"}
NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def memory_mib(value: str, *, allocated: bool = False) -> int:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([MGT]?)", value)
    if not match:
        raise ValueError("INVALID_MEMORY_ACCOUNTING")
    # Slurm may render TRES memory as e.g. 64.50G. Never round configured
    # capacity up or allocated memory down when deriving free capacity.
    mib = Decimal(match[1]) * {"": 1, "M": 1, "G": 1024, "T": 1048576}[match[2]]
    return int(mib.to_integral_value(rounding=ROUND_CEILING if allocated else ROUND_FLOOR))


def tres(value: str) -> dict[str, str]:
    return dict(item.split("=", 1) for item in value.split(",") if "=" in item)


def candidate(line: str, verified: set[str]) -> dict[str, Any]:
    fields = dict(re.findall(r"(?:^|\s)([A-Za-z][A-Za-z0-9]*)=([^\s]*)", line))
    name = fields.get("NodeName", "")
    if not NODE.fullmatch(name):
        raise ValueError("INVALID_NODE_IDENTITY")
    cfg, used = tres(fields.get("CfgTRES", "")), tres(fields.get("AllocTRES", ""))
    gpu_entries = re.findall(r"(?:^|,)gpu(?::([A-Za-z0-9_]+))?:(\d+)(?:\([^)]*\))?",
                             fields.get("Gres", ""))
    total = sum(int(count) for _, count in gpu_entries)
    typed = sorted(kind for kind, count in gpu_entries
                   if kind.lower() in {"rtx3090", "rtx_3090"} and int(count) > 0)
    try:
        allocated = int(used.get("gres/gpu", str(sum(
            int(v) for k, v in used.items() if k.startswith("gres/gpu:")))))
        cpu_total = int(cfg.get("cpu", "0"))
        cpu_used = int(used.get("cpu", "0"))
    except ValueError as error:
        raise ValueError("INVALID_RESOURCE_ACCOUNTING") from error
    if allocated < 0 or cpu_total < 0 or cpu_used < 0:
        raise ValueError("INVALID_RESOURCE_ACCOUNTING")
    memory_total = memory_mib(cfg.get("mem", ""))
    memory_used = memory_mib(used.get("mem", "0"), allocated=True)
    cpu_free, mem_free = cpu_total - cpu_used, memory_total - memory_used
    # Bare IDLE/MIXED only: DOWN/DRAIN/maintenance/power-state modifiers fail closed.
    available = (fields.get("State") in {"IDLE", "MIXED"}
                 and "AllocTRES" in fields and total > allocated
                 and cpu_free >= 4 and mem_free >= 32768)
    # Queue admission uses configured capacity, never a claim of free resources.
    # Only bare operational states pass; no DOWN/DRAIN/power/maintenance override.
    queue_available = (fields.get("State") in {"IDLE", "MIXED", "ALLOCATED"}
                       and "AllocTRES" in fields and total >= 1
                       and cpu_total >= 4 and memory_total >= 32768
                       and 0 <= allocated <= total and cpu_free >= 0 and mem_free >= 0
                       and all(kind in {"", "normal", "rtx3090", "rtx_3090"}
                               for kind, _ in gpu_entries))
    basis = ("SCHEDULER_TYPED_RTX3090" if typed else
             "OWNER_VERIFIED_NODE" if name in verified else
             "HISTORICAL_ONLY" if name in HISTORICAL else "MODEL_UNKNOWN")
    return {"node": name, "state": fields.get("State", "UNKNOWN"),
            "gres": fields.get("Gres", ""), "gpu_free_estimate": max(0, total - allocated),
            "cpu_free": cpu_free, "memory_free_mib": mem_free,
            "cpu_configured": cpu_total, "memory_configured_mib": memory_total,
            "gpu_configured": total, "queue_candidate": queue_available,
            "resource_candidate": available, "model_basis": basis,
            "request_gres": "gpu:" + typed[0] + ":1" if typed else "gpu:1",
            "runtime_gpu_verified": False}


def choose(rows: list[dict[str, Any]], node: str | None, historical: bool, *,
           queue: bool = False) -> dict[str, Any]:
    if queue:
        if node not in HISTORICAL or not historical:
            raise ValueError("QUEUE_REQUIRES_EXPLICIT_HISTORICAL_NODE_AND_OPT_IN")
        eligible = [row for row in rows if row["node"] == node and row["queue_candidate"]
                    and row["model_basis"] in {"HISTORICAL_ONLY", "SCHEDULER_TYPED_RTX3090"}]
        if len(eligible) != 1:
            raise ValueError("NO_EVIDENCED_RTX3090_QUEUE_CANDIDATE")
        # Preserve the historical node's original generic request. The actual
        # exactly-one-RTX3090 check remains mandatory inside the allocated job.
        return {**eligible[0], "request_gres": "gpu:1"}
    eligible = [row for row in rows if row["resource_candidate"]
                and (node is None or row["node"] == node)
                and (row["model_basis"] in {"SCHEDULER_TYPED_RTX3090", "OWNER_VERIFIED_NODE"}
                     or historical and row["model_basis"] == "HISTORICAL_ONLY")]
    if not eligible:
        raise ValueError("NO_EVIDENCED_RTX3090_RESOURCE_CANDIDATE")
    return min(eligible, key=lambda row: (row["model_basis"] != "SCHEDULER_TYPED_RTX3090",
                                        row["state"] != "IDLE", row["node"]))


def query(arguments: list[str]) -> str:
    return subprocess.check_output(arguments, text=True, timeout=15)


def queue_partition() -> dict[str, Any]:
    """Reject explicit partition/account restrictions; Slurm still admits the job.

No association/QoS quota, start time, or resource allocation is certified here.
Conservative group/QoS handling avoids guessing identities or changing a request.
"""
    raw = query(["scontrol", "show", "partition", PARTITION, "--oneliner"])
    fields = dict(re.findall(r"(?:^|\s)([A-Za-z][A-Za-z0-9]*)=([^\s]*)", raw))
    if fields.get("PartitionName") != PARTITION or fields.get("State") != "UP":
        raise ValueError("QUEUE_PARTITION_NOT_UP_OR_BOUND")
    if (fields.get("AllowAccounts") != "ALL"
            and ACCOUNT not in fields.get("AllowAccounts", "").split(",")) or ACCOUNT in fields.get("DenyAccounts", "").split(","):
        raise ValueError("QUEUE_PARTITION_ACCOUNT_DENIED")
    if (fields.get("AllowGroups") != "ALL" or fields.get("RootOnly") != "NO"
            or fields.get("ReqResv") != "NO" or fields.get("AllowQos") != "ALL"
            or fields.get("DenyQos", "") not in {"", "N/A", "(null)"}):
        raise ValueError("QUEUE_PARTITION_POLICY_REQUIRES_UNVERIFIED_ADMISSION")
    maximum = fields.get("MaxTime", "")
    if maximum != "UNLIMITED":
        match = re.fullmatch(r"(?:(\d+)-)?(\d+):(\d{2}):(\d{2})", maximum)
        if (not match or int(match[3]) >= 60 or int(match[4]) >= 60
                or int(match[1] or 0) * 86400 + int(match[2]) * 3600
                + int(match[3]) * 60 + int(match[4]) < 3600):
            raise ValueError("QUEUE_PARTITION_TIME_LIMIT")
    return {"partition": PARTITION, "state": "UP", "account": ACCOUNT,
            "explicit_policy_check": "PASS", "account_qos_admission_verified": False}


def discover(verified: set[str]) -> list[dict[str, Any]]:
    names = sorted(set(query(["sinfo", "--noheader", "--Node", "--partition=" + PARTITION,
                              "--format=%N"]).split()))
    if len(names) > 64 or any(not NODE.fullmatch(name) for name in names):
        raise ValueError("INVALID_OR_UNBOUNDED_NODE_LIST")
    rows = []
    for name in names:
        row = candidate(query(["scontrol", "show", "node", name, "--oneliner"]), verified)
        if row["node"] != name:
            raise ValueError("NODE_RESPONSE_BINDING")
        rows.append(row)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--select", action="store_true", help="fresh discovery; no allocation")
    parser.add_argument("--node", help="optional explicit choice from displayed candidates")
    parser.add_argument("--allow-historical", action="store_true",
                        help="accept known historical node as a lead, not current proof")
    parser.add_argument("--queue", action="store_true",
                        help="opt in to waiting on explicit historical node; no allocation guarantee")
    parser.add_argument("--verified-node", action="append", default=[],
                        help="owner declaration backed by retained RTX3090 node evidence")
    args = parser.parse_args()
    if any(not NODE.fullmatch(name) for name in [*args.verified_node, *([args.node] if args.node else [])]):
        raise ValueError("INVALID_NODE_ARGUMENT")
    partition = None
    if args.queue:
        if args.node not in HISTORICAL or not args.allow_historical or args.verified_node:
            raise ValueError("QUEUE_REQUIRES_EXPLICIT_HISTORICAL_NODE_AND_OPT_IN")
        partition = queue_partition()
    rows = discover(set(args.verified_node))
    report = {"partition": PARTITION, "candidates": rows,
              "allocation_guaranteed": False, "authority": "OWNER_DISCOVERY_ONLY",
              "selection_mode": "QUEUED_HISTORICAL_NODE" if args.queue else "FREE_NOW_ESTIMATE",
              "partition_policy": partition, "account_qos_admission_verified": False}
    print(json.dumps(report, sort_keys=True), file=sys.stderr if args.select else sys.stdout)
    if args.select:
        selected = choose(rows, args.node, args.allow_historical, queue=args.queue)
        print(selected["node"], selected["request_gres"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
