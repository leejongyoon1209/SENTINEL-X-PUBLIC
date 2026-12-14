"""CPU-only queued-selection contract tests; scheduler calls are synthetic.

No real sbatch, allocation, weights, training, CUDA, or controlled file writes.
The actual submit/job shell scripts are separately syntax checked and hashed.
"""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import gpu_resources as resources


PARTITION = (
    "PartitionName=debug_ce_ugrad State=UP AllowAccounts=root,ugrad_ce "
    "AllowGroups=ALL AllowQos=ALL RootOnly=NO ReqResv=NO MaxTime=04:00:00"
)


def node(*, name="moana-y1", state="MIXED", gres="gpu:normal:8",
         configured="cpu=96,mem=128G,gres/gpu=8",
         allocated="cpu=96,mem=128G,gres/gpu=8"):
    return f"NodeName={name} State={state} Gres={gres} CfgTRES={configured} AllocTRES={allocated}"


class QueuedSelectionTests(unittest.TestCase):
    def test_busy_node_requires_explicit_queued_selection(self):
        row = resources.candidate(node(), set())
        self.assertEqual(row["gpu_free_estimate"], 0)
        self.assertEqual(row["cpu_free"], 0)
        self.assertEqual(row["memory_free_mib"], 0)
        self.assertFalse(row["resource_candidate"])
        self.assertTrue(row["queue_candidate"])
        self.assertFalse(row["runtime_gpu_verified"])
        with self.assertRaisesRegex(ValueError, "NO_EVIDENCED"):
            resources.choose([row], "moana-y1", True)
        result = resources.choose([row], "moana-y1", True, queue=True)
        self.assertEqual((result["node"], result["request_gres"]), ("moana-y1", "gpu:1"))

    def test_default_free_now_and_original_request_are_preserved(self):
        row = resources.candidate(node(state="IDLE", allocated="cpu=0,mem=0M,gres/gpu=0"), set())
        self.assertTrue(row["resource_candidate"])
        self.assertEqual(resources.choose([row], "moana-y1", True)["request_gres"], "gpu:1")
        typed = resources.candidate(node(gres="gpu:rtx3090:8"), set())
        self.assertEqual(resources.choose([typed], "moana-y1", True, queue=True)["request_gres"], "gpu:1")

    def test_only_bare_operational_states_allow_queuing(self):
        for state in ("IDLE", "MIXED", "ALLOCATED"):
            with self.subTest(state=state):
                row = resources.candidate(node(state=state), set())
                self.assertEqual(resources.choose([row], "moana-y1", True, queue=True)["node"], "moana-y1")
        for state in ("DOWN", "DRAIN", "DRAINED", "FAIL", "FUTURE", "UNKNOWN", "IDLE+DRAIN",
                      "MIXED+DRAIN", "ALLOCATED+DRAIN", "MIXED+NOT_RESPONDING",
                      "IDLE+POWERED_DOWN", "IDLE+MAINT", "RESERVED"):
            with self.subTest(state=state):
                row = resources.candidate(node(state=state), set())
                with self.assertRaisesRegex(ValueError, "NO_EVIDENCED"):
                    resources.choose([row], "moana-y1", True, queue=True)

    def test_opt_in_cannot_choose_unmapped_or_implicit_node(self):
        rows = [resources.candidate(node(), set()),
                resources.candidate(node(name="new-node", gres="gpu:rtx3090:8"), set())]
        for selected, historical in ((None, True), ("new-node", True), ("moana-y1", False)):
            with self.subTest(node=selected, historical=historical):
                with self.assertRaisesRegex(ValueError, "QUEUE_REQUIRES_EXPLICIT"):
                    resources.choose(rows, selected, historical, queue=True)
        with self.assertRaisesRegex(ValueError, "NO_EVIDENCED"):
            resources.choose(rows[1:], "moana-y1", True, queue=True)

    def test_configured_capacity_missing_accounting_or_wrong_gpu_fails(self):
        invalid = [node(gres="gpu:normal:0", allocated="cpu=0,mem=0M,gres/gpu=0"),
                   node(configured="cpu=3,mem=128G", allocated="cpu=0,mem=0M,gres/gpu=8"),
                   node(configured="cpu=96,mem=31G", allocated="cpu=0,mem=0M,gres/gpu=8"),
                   node().split(" AllocTRES")[0], node(allocated="cpu=97,mem=128G,gres/gpu=8"),
                   node(allocated="cpu=96,mem=129G,gres/gpu=8"),
                   node(allocated="cpu=96,mem=128G,gres/gpu=9"),
                   node(gres="gpu:a2000:8"), node(gres="gpu:rtx3090ti:8")]
        for line in invalid:
            with self.subTest(line=line):
                row = resources.candidate(line, set())
                with self.assertRaisesRegex(ValueError, "NO_EVIDENCED"):
                    resources.choose([row], "moana-y1", True, queue=True)
        for allocation in ("cpu=-1,mem=0M,gres/gpu=0", "cpu=1,mem=UNKNOWN,gres/gpu=0",
                           "cpu=0,mem=0M,gres/gpu=-1"):
            with self.subTest(allocation=allocation):
                with self.assertRaisesRegex(ValueError, "INVALID_.*ACCOUNTING"):
                    resources.candidate(node(allocated=allocation), set())

    def test_partition_policy_and_time_limits(self):
        with patch.object(resources, "query", return_value=PARTITION):
            policy = resources.queue_partition()
            self.assertFalse(policy["account_qos_admission_verified"])
        changes = [("State=UP", "State=DOWN"), ("State=UP", "State=INACTIVE"),
                   ("State=UP", "State=DRAIN"), ("PartitionName=debug_ce_ugrad", "PartitionName=other"),
                   ("AllowAccounts=root,ugrad_ce", "AllowAccounts=root"),
                   ("AllowAccounts=root,ugrad_ce", "AllowAccounts=ALL DenyAccounts=ugrad_ce"),
                   ("AllowAccounts=root,ugrad_ce", "AllowAccounts=root,ugrad_ce_extra"),
                   ("AllowGroups=ALL", "AllowGroups=unknown"), ("AllowQos=ALL", "AllowQos=unknown"),
                   ("AllowQos=ALL", "AllowQos=ALL DenyQos=ugrad"),
                   ("RootOnly=NO", "RootOnly=YES"), ("ReqResv=NO", "ReqResv=YES"),
                   ("MaxTime=04:00:00", "MaxTime=00:59:59"),
                   ("MaxTime=04:00:00", "MaxTime=UNKNOWN"),
                   ("MaxTime=04:00:00", "MaxTime=00:99:00")]
        for before, after in changes:
            with self.subTest(change=after):
                with patch.object(resources, "query", return_value=PARTITION.replace(before, after)):
                    with self.assertRaisesRegex(ValueError, "QUEUE_PARTITION"):
                        resources.queue_partition()
        for maximum in ("01:00:00", "1-00:00:00", "UNLIMITED"):
            with self.subTest(maximum=maximum):
                with patch.object(resources, "query", return_value=PARTITION.replace("04:00:00", maximum)):
                    resources.queue_partition()

    def test_cli_mode_reports_unallocated_and_only_read_queries(self):
        calls = []

        def query(args):
            calls.append(args)
            if args == ["scontrol", "show", "partition", "debug_ce_ugrad", "--oneliner"]:
                return PARTITION
            if args[0] == "sinfo":
                return "moana-y1\n"
            if args == ["scontrol", "show", "node", "moana-y1", "--oneliner"]:
                return node()
            raise AssertionError("UNEXPECTED_COMMAND")

        output, diagnostics = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["gpu_resources.py", "--select", "--queue", "--node", "moana-y1", "--allow-historical"]), \
             patch.object(resources, "query", query), redirect_stdout(output), redirect_stderr(diagnostics):
            self.assertEqual(resources.main(), 0)
        self.assertEqual(output.getvalue(), "moana-y1 gpu:1\n")
        report = json.loads(diagnostics.getvalue())
        self.assertEqual(report["selection_mode"], "QUEUED_HISTORICAL_NODE")
        self.assertFalse(report["allocation_guaranteed"])
        self.assertFalse(report["account_qos_admission_verified"])
        self.assertFalse(report["candidates"][0]["runtime_gpu_verified"])
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(call[0] in {"sinfo", "scontrol"} for call in calls))

    def test_bad_cli_opt_in_denied_before_discovery(self):
        for flags in (["--queue"], ["--queue", "--node", "moana-y1"],
                      ["--queue", "--allow-historical"],
                      ["--queue", "--node", "new-node", "--allow-historical"],
                      ["--queue", "--node", "moana-y1", "--allow-historical", "--verified-node", "moana-y1"]):
            with self.subTest(flags=flags):
                with patch.object(sys, "argv", ["gpu_resources.py", *flags]), \
                     patch.object(resources, "query", side_effect=AssertionError("QUERY_NOT_ALLOWED")):
                    with self.assertRaisesRegex(ValueError, "QUEUE_REQUIRES_EXPLICIT"):
                        resources.main()

    def test_scheduler_read_errors_have_no_fallback(self):
        for error in (subprocess.CalledProcessError(1, ["scontrol"]),
                      subprocess.TimeoutExpired(["scontrol"], 15)):
            with self.subTest(error=type(error).__name__):
                with patch.object(resources, "query", side_effect=error):
                    with self.assertRaises(type(error)):
                        resources.queue_partition()

    def test_node_disappears_or_changes_before_selection(self):
        # Partition-filtered discovery cannot select a node absent from sinfo.
        with patch.object(resources, "query", return_value=""):
            with self.assertRaisesRegex(ValueError, "NO_EVIDENCED"):
                resources.choose(resources.discover(set()), "moana-y1", True, queue=True)
        outputs = iter(["moana-y1\n", node(state="DOWN")])
        with patch.object(resources, "query", side_effect=lambda args: next(outputs)):
            with self.assertRaisesRegex(ValueError, "NO_EVIDENCED"):
                resources.choose(resources.discover(set()), "moana-y1", True, queue=True)

    def test_submit_and_job_bytes_preserve_all_existing_guards(self):
        source = Path(__file__).resolve().parent
        expected = {"submit.sh": "17eab30f55471676e7604688dc822721a75ff010ab77e85222269beee7ea3f99",
                    "job.sh": "91df053b5263387290132f0c766deee7a4ddc5031c7602ca88d0a03565921426",
                    "train_chronos.py": "21354949553a6ffe9a76441fd8bcf492eb3d8bcd34206e34a9b044d590186794"}
        for name, pin in expected.items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((source / name).read_bytes()).hexdigest(), pin)


if __name__ == "__main__":
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(QueuedSelectionTests))
    print(json.dumps({"classification": "CPU_ONLY_SYNTHETIC_QUEUE_BOUNDARY_NOT_SUBMISSION",
                      "tests": result.testsRun, "pass": result.wasSuccessful(),
                      "real_scheduler_calls": 0, "slurm_submissions": 0, "training_calls": 0}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
