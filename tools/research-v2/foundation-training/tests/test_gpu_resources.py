"""Synthetic scheduler output and CUDA admission; no cluster or GPU access."""
from __future__ import annotations

import sys
from argparse import Namespace
from types import SimpleNamespace
from typing import Any

import gpu_resources as resources
import pytest
from train_chronos import run, verify_gpu


def node(name: str = "test-a", state: str = "IDLE", gres: str = "gpu:normal:8",
         allocated: str = "cpu=0,mem=0M,gres/gpu=0") -> str:
    return (f"NodeName={name} State={state} Gres={gres} "
            f"CfgTRES=cpu=32,mem=128G,gres/gpu=8 AllocTRES={allocated}")


@pytest.mark.parametrize("state", ["DOWN", "DRAIN", "DRAINED", "IDLE+DRAIN", "MIXED+DRAIN",
                                 "ALLOCATED", "UNKNOWN", "IDLE+POWERED_DOWN"])
def test_unavailable_nodes_rejected(state: str) -> None:
    row = resources.candidate(node(state=state, gres="gpu:rtx3090:8"), set())
    assert not row["resource_candidate"]
    with pytest.raises(ValueError, match="NO_EVIDENCED"):
        resources.choose([row], None, False)


def test_generic_idle_does_not_prove_model() -> None:
    row = resources.candidate(node(), set())
    assert row["resource_candidate"] and row["model_basis"] == "MODEL_UNKNOWN"
    with pytest.raises(ValueError, match="NO_EVIDENCED"):
        resources.choose([row], None, False)


def test_unknown_memory_is_not_counted_as_zero() -> None:
    with pytest.raises(ValueError, match="INVALID_MEMORY_ACCOUNTING"):
        resources.candidate(node(allocated="cpu=8,mem=UNKNOWN,gres/gpu=1"), {"test-a"})


def test_actual_slurm_fractional_gib_accounting() -> None:
    row = resources.candidate(node(state="MIXED", allocated="cpu=8,mem=64.50G,gres/gpu=3"), {"test-a"})
    assert row["memory_free_mib"] == 128 * 1024 - 66048
    assert row["resource_candidate"]


def test_fractional_mib_never_overstates_free_capacity() -> None:
    assert resources.memory_mib("32768.9M") == 32768
    assert resources.memory_mib("0.1M", allocated=True) == 1
    line = node(allocated="cpu=0,mem=0.1M,gres/gpu=0").replace("mem=128G", "mem=32768.9M")
    row = resources.candidate(line, {"test-a"})
    assert row["memory_free_mib"] == 32767
    assert not row["resource_candidate"]


@pytest.mark.parametrize("value", ["UNKNOWN", "NaNG", "InfinityG", "-1G", "1e3M", "1.2.3G"])
def test_invalid_fractional_accounting_remains_rejected(value: str) -> None:
    with pytest.raises(ValueError, match="INVALID_MEMORY_ACCOUNTING"):
        resources.memory_mib(value, allocated=True)


def test_historical_requires_explicit_opt_in_and_live_resources() -> None:
    row = resources.candidate(node(name="moana-y1"), set())
    with pytest.raises(ValueError, match="NO_EVIDENCED"):
        resources.choose([row], None, False)
    assert resources.choose([row], None, True)["node"] == "moana-y1"
    down = resources.candidate(node(name="moana-y1", state="DOWN", gres="gpu:normal:0"), set())
    with pytest.raises(ValueError, match="NO_EVIDENCED"):
        resources.choose([down], None, True)


def test_typed_request_preserves_observed_gres_and_dynamic_node() -> None:
    rows = [resources.candidate(node(name="new-node", gres="gpu:rtx_3090:8(S:0-1)"), set()),
            resources.candidate(node(name="unknown"), set())]
    selected = resources.choose(rows, None, False)
    assert selected["node"] == "new-node"
    assert selected["request_gres"] == "gpu:rtx_3090:1"
    assert selected["runtime_gpu_verified"] is False


def test_owner_evidenced_node_can_change_without_source_edit() -> None:
    row = resources.candidate(node(name="new-node"), {"new-node"})
    assert resources.choose([row], "new-node", False)["model_basis"] == "OWNER_VERIFIED_NODE"


@pytest.mark.parametrize("allocated,eligible", [
    ("cpu=8,mem=64G,gres/gpu=3", True),
    ("cpu=8,mem=64G,gres/gpu=8", False),
    ("cpu=30,mem=64G,gres/gpu=3", False),
    ("cpu=8,mem=120G,gres/gpu=3", False),
])
def test_mixed_resource_accounting(allocated: str, eligible: bool) -> None:
    row = resources.candidate(node(state="MIXED", allocated=allocated), {"test-a"})
    assert row["resource_candidate"] is eligible


def test_submission_fresh_discovery_refuses_changed_node(monkeypatch: pytest.MonkeyPatch) -> None:
    outputs = iter(["test-a\n", node(gres="gpu:rtx3090:8"), "test-a\n", node(state="DOWN")])
    calls: list[list[str]] = []

    def query(arguments: list[str]) -> str:
        calls.append(arguments)
        return next(outputs)

    monkeypatch.setattr(resources, "query", query)
    assert resources.choose(resources.discover(set()), None, False)["node"] == "test-a"
    with pytest.raises(ValueError, match="NO_EVIDENCED"):
        resources.choose(resources.discover(set()), None, False)
    assert all(call[0] in {"sinfo", "scontrol"} for call in calls)


def test_node_binding_and_unsafe_name_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(resources, "query", lambda args: "test-a\n" if args[0] == "sinfo" else node("other"))
    with pytest.raises(ValueError, match="NODE_RESPONSE_BINDING"):
        resources.discover(set())
    monkeypatch.setattr(resources, "query", lambda args: "--malicious\n")
    with pytest.raises(ValueError, match="INVALID_OR_UNBOUNDED"):
        resources.discover(set())


def fake_torch(name: str, count: int = 1) -> Any:
    return SimpleNamespace(cuda=SimpleNamespace(is_available=lambda: True,
                           device_count=lambda: count, get_device_name=lambda index: name))


@pytest.mark.parametrize("name", ["NVIDIA RTX A2000 12GB", "NVIDIA GeForce RTX 3090 Ti", "UNKNOWN"])
def test_wrong_gpu_rejected_before_checkpoint_or_model(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv("SLURM_JOB_ID", "synthetic")
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setenv("TRANSFORMERS_OFFLINE", "1")
    monkeypatch.setattr("platform.node", lambda: "test-compute")
    monkeypatch.setitem(sys.modules, "torch", fake_torch(name))
    # No checkpoint/data arguments supplied: these must not be touched on refusal.
    with pytest.raises(ValueError, match="APPROVED_RTX3090_REQUIRED"):
        run(Namespace())


def test_runtime3090_and_device_count() -> None:
    assert verify_gpu(fake_torch("NVIDIA GeForce RTX 3090")) == "NVIDIA GeForce RTX 3090"
    with pytest.raises(ValueError, match="ONE_CUDA_DEVICE_REQUIRED"):
        verify_gpu(fake_torch("NVIDIA GeForce RTX 3090", 2))
