"""Deterministic split and seed primitives from the frozen Dataset v2 contract."""

from __future__ import annotations

import hashlib
import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import numpy as np

from .canonical import canonical_bytes, canonical_sha256
from .constants import DATASET_NAME, ROOT_SEED, Split, TenantPartition

SEED_DOMAINS = frozenset(
    {
        "normal/train",
        "normal/validation",
        "normal/test",
        "hard-negative/test",
        "identity",
        "schedule",
        "split-audit",
    }
)


def tenant_bucket(tenant_id: str) -> int:
    """Return the frozen, finite-list-independent modulo-100 bucket."""
    normalized = str(UUID(tenant_id))
    digest = hashlib.sha256(canonical_bytes(["tenant-partition-v2", normalized])).digest()
    return int.from_bytes(digest[:8], "big", signed=False) % 100


def tenant_partition(tenant_id: str) -> TenantPartition:
    """Buckets 0..19 are HOLDOUT; 20..99 are DEVELOPMENT (no list balancing)."""
    bucket = tenant_bucket(tenant_id)
    return TenantPartition.HOLDOUT if bucket < 20 else TenantPartition.DEVELOPMENT


def derived_seed(domain: str, *parts: Any) -> int:
    if domain not in SEED_DOMAINS and not domain.startswith("attack/test/"):
        raise ValueError(f"undeclared seed domain: {domain}")
    material = canonical_bytes(["security-telemetry-v2-seed-v1", ROOT_SEED, domain, *parts])
    return int.from_bytes(hashlib.sha256(material).digest()[:16], "big", signed=False)


def rng_for(domain: str, *parts: Any) -> np.random.Generator:
    return np.random.Generator(np.random.PCG64DXSM(derived_seed(domain, *parts)))


@dataclass(frozen=True)
class NormalBlock:
    block_id: str
    start: str
    end: str


def assign_normal_blocks(
    blocks: Sequence[NormalBlock], partition: TenantPartition
) -> dict[str, Split]:
    if len(blocks) < 5:
        raise ValueError("normal block assignment requires N >= 5")
    if any(blocks[i].start >= blocks[i].end for i in range(len(blocks))):
        raise ValueError("normal blocks must have positive duration")
    if any(blocks[i - 1].end > blocks[i].start for i in range(1, len(blocks))):
        raise ValueError("normal blocks must be chronological and non-overlapping")
    if partition is TenantPartition.HOLDOUT:
        return {block.block_id: Split.TEST_BENIGN for block in blocks}
    train_count = math.floor(0.60 * len(blocks))
    validation_end = math.floor(0.80 * len(blocks))
    assignments = {
        block.block_id: (
            Split.TRAIN_NORMAL
            if index < train_count
            else Split.VALIDATION_NORMAL
            if index < validation_end
            else Split.TEST_BENIGN
        )
        for index, block in enumerate(blocks)
    }
    if set(assignments.values()) != {
        Split.TRAIN_NORMAL,
        Split.VALIDATION_NORMAL,
        Split.TEST_BENIGN,
    }:
        raise ValueError("every development normal partition must be non-empty")
    return assignments


def validate_group_disjointness(memberships: Iterable[dict[str, str | None]]) -> None:
    group_fields = (
        "actor_group_id",
        "episode_id",
        "session_operation_id",
        "generator_group_id",
        "seed_group_id",
        "near_duplicate_group_id",
    )
    observed: dict[tuple[str, str], str] = {}
    for membership in memberships:
        split = membership["split"]
        if split is None:
            raise ValueError("split is required")
        for field in group_fields:
            value = membership.get(field)
            if value is None:
                continue
            key = (field, value)
            previous = observed.setdefault(key, split)
            if previous != split:
                raise ValueError(f"{field} {value!r} crosses splits: {previous}, {split}")


def validate_tenant_split_policy(memberships: Iterable[dict[str, str | None]]) -> None:
    observed_partitions: dict[str, str] = {}
    for membership in memberships:
        split = membership.get("split")
        partition = membership.get("tenant_partition")
        tenant_scope = membership.get("tenant_scope")
        if tenant_scope is not None:
            if partition not in {TenantPartition.HOLDOUT, TenantPartition.DEVELOPMENT}:
                raise ValueError("known tenant requires a declared frozen partition")
            previous = observed_partitions.setdefault(tenant_scope, str(partition))
            if previous != partition:
                raise ValueError(f"tenant {tenant_scope!r} has conflicting partitions")
        if tenant_scope is None and split in {Split.TRAIN_NORMAL, Split.VALIDATION_NORMAL}:
            raise ValueError("null-tenant opportunities are TEST-only")
        if partition == TenantPartition.HOLDOUT and split in {
            Split.TRAIN_NORMAL,
            Split.VALIDATION_NORMAL,
        }:
            raise ValueError("HOLDOUT tenants are TEST-only")
        episode_kind = membership.get("episode_kind")
        if episode_kind == "ATTACK" and split != Split.TEST_ATTACK:
            raise ValueError("attack opportunities must be TEST_ATTACK")
        if episode_kind == "HARD_NEGATIVE" and split != Split.TEST_HARD_NEGATIVE:
            raise ValueError("hard-negative opportunities must be TEST_HARD_NEGATIVE")


def validate_tenant_partition_map(
    tenant_partitions: dict[str, str], memberships: Iterable[dict[str, str | None]]
) -> None:
    for tenant_id, declared in tenant_partitions.items():
        expected = tenant_partition(tenant_id).value
        if declared != expected:
            raise ValueError(
                f"tenant {tenant_id!r} partition {declared!r} disagrees with hash bucket {expected!r}"
            )
    for membership in memberships:
        tenant_scope = membership.get("tenant_scope")
        if tenant_scope is None:
            continue
        if tenant_scope not in tenant_partitions:
            raise ValueError(f"known tenant {tenant_scope!r} is absent from tenant partition map")
        if membership.get("tenant_partition") != tenant_partitions[tenant_scope]:
            raise ValueError(f"tenant {tenant_scope!r} membership partition disagrees with map")


def build_split_manifest(
    tenant_partitions: dict[str, str],
    ordered_time_blocks: list[dict[str, str]],
    memberships: list[dict[str, str | None]],
) -> dict[str, Any]:
    validate_group_disjointness(memberships)
    validate_tenant_split_policy(memberships)
    validate_tenant_partition_map(tenant_partitions, memberships)
    return {
        "dataset_name": DATASET_NAME,
        "dataset_protocol_version": "2.0.0",
        "root_seed": ROOT_SEED,
        "tenant_partitions": dict(sorted(tenant_partitions.items())),
        "ordered_time_blocks": ordered_time_blocks,
        "memberships": sorted(memberships, key=lambda row: str(row["opportunity_id"])),
        "seed_domains": sorted(SEED_DOMAINS),
        "group_hash": canonical_sha256(
            sorted(memberships, key=lambda row: str(row["opportunity_id"]))
        ),
        "seal_state": "DRAFT",
    }
