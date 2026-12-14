import pytest

from sentinel_dataset_v2.constants import Split, TenantPartition
from sentinel_dataset_v2.splits import (
    NormalBlock,
    assign_normal_blocks,
    build_split_manifest,
    derived_seed,
    rng_for,
    tenant_bucket,
    tenant_partition,
    validate_group_disjointness,
    validate_tenant_partition_map,
    validate_tenant_split_policy,
)


def blocks(count: int) -> list[NormalBlock]:
    return [
        NormalBlock(str(i), f"2026-01-{i + 1:02d}T00:00:00Z", f"2026-01-{i + 1:02d}T01:00:00Z")
        for i in range(count)
    ]


def test_tenant_partition_deterministic() -> None:
    tenant = "00000000-0000-4000-8000-000000000001"
    assert tenant_partition(tenant) == tenant_partition(tenant)
    assert tenant_partition(tenant) in TenantPartition


def test_tenant_partition_boundary_golden_vectors() -> None:
    bucket_19 = "00000000-0000-0000-0000-000000000006"
    bucket_20 = "00000000-0000-0000-0000-000000000057"
    assert tenant_bucket(bucket_19) == 19
    assert tenant_partition(bucket_19) is TenantPartition.HOLDOUT
    assert tenant_bucket(bucket_20) == 20
    assert tenant_partition(bucket_20) is TenantPartition.DEVELOPMENT


def test_tenant_hash_membership_is_not_finite_list_balancing() -> None:
    tenants = [f"00000000-0000-0000-0000-{index:012d}" for index in range(1, 11)]
    original = {tenant: tenant_partition(tenant) for tenant in tenants}
    reversed_order = {tenant: tenant_partition(tenant) for tenant in reversed(tenants)}
    extended = {
        tenant: tenant_partition(tenant)
        for tenant in [*tenants, "ffffffff-ffff-ffff-ffff-ffffffffffff"]
    }
    assert original == reversed_order
    assert all(extended[tenant] == partition for tenant, partition in original.items())
    assert sum(value is TenantPartition.HOLDOUT for value in original.values()) != 2


def test_partition_map_must_match_hash_and_membership() -> None:
    holdout = "00000000-0000-0000-0000-000000000006"
    with pytest.raises(ValueError):
        validate_tenant_partition_map({holdout: "DEVELOPMENT"}, [])
    with pytest.raises(ValueError):
        validate_tenant_partition_map(
            {holdout: "HOLDOUT"},
            [
                {
                    "tenant_scope": holdout,
                    "tenant_partition": "DEVELOPMENT",
                    "split": "TEST_BENIGN",
                }
            ],
        )


def test_seed_and_pcg64dxsm_repeatability() -> None:
    assert derived_seed("normal/train", "fixture") == derived_seed("normal/train", "fixture")
    assert (
        rng_for("normal/train", "fixture").integers(0, 2**32, 8).tolist()
        == rng_for("normal/train", "fixture").integers(0, 2**32, 8).tolist()
    )
    with pytest.raises(ValueError):
        derived_seed("invented/domain")


def test_chronological_split_boundaries() -> None:
    assigned = assign_normal_blocks(blocks(10), TenantPartition.DEVELOPMENT)
    assert (
        list(assigned.values())
        == [Split.TRAIN_NORMAL] * 6 + [Split.VALIDATION_NORMAL] * 2 + [Split.TEST_BENIGN] * 2
    )
    assert set(assign_normal_blocks(blocks(5), TenantPartition.HOLDOUT).values()) == {
        Split.TEST_BENIGN
    }


def test_invalid_or_too_few_blocks_rejected() -> None:
    with pytest.raises(ValueError):
        assign_normal_blocks(blocks(4), TenantPartition.DEVELOPMENT)
    invalid = [
        NormalBlock("a", "2026-01-02T00:00:00Z", "2026-01-02T01:00:00Z"),
        NormalBlock("b", "2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z"),
    ] + blocks(3)
    with pytest.raises(ValueError):
        assign_normal_blocks(invalid, TenantPartition.DEVELOPMENT)


def test_group_disjointness_failure() -> None:
    rows: list[dict[str, str | None]] = [
        {"opportunity_id": "a", "split": "TRAIN_NORMAL", "actor_group_id": "same"},
        {"opportunity_id": "b", "split": "TEST_BENIGN", "actor_group_id": "same"},
    ]
    with pytest.raises(ValueError):
        validate_group_disjointness(rows)


def test_null_and_holdout_tenants_are_test_only() -> None:
    with pytest.raises(ValueError):
        validate_tenant_split_policy(
            [{"tenant_scope": None, "tenant_partition": None, "split": "TRAIN_NORMAL"}]
        )
    with pytest.raises(ValueError):
        validate_tenant_split_policy(
            [
                {
                    "tenant_scope": "tenant",
                    "tenant_partition": "HOLDOUT",
                    "split": "VALIDATION_NORMAL",
                }
            ]
        )


def test_attack_and_hard_negative_cannot_enter_normal_splits() -> None:
    for kind, split in (
        ("ATTACK", "TRAIN_NORMAL"),
        ("ATTACK", "VALIDATION_NORMAL"),
        ("HARD_NEGATIVE", "TRAIN_NORMAL"),
        ("HARD_NEGATIVE", "VALIDATION_NORMAL"),
    ):
        with pytest.raises(ValueError):
            validate_tenant_split_policy(
                [
                    {
                        "tenant_scope": "tenant",
                        "tenant_partition": "DEVELOPMENT",
                        "split": split,
                        "episode_kind": kind,
                    }
                ]
            )


def test_null_group_identifiers_do_not_collapse_unrelated_rows() -> None:
    validate_group_disjointness(
        [
            {"opportunity_id": "a", "split": "TRAIN_NORMAL", "actor_group_id": None},
            {"opportunity_id": "b", "split": "TEST_BENIGN", "actor_group_id": None},
        ]
    )


def test_split_manifest_is_deterministic() -> None:
    holdout = "00000000-0000-0000-0000-000000000006"
    development = "00000000-0000-0000-0000-000000000057"
    members: list[dict[str, str | None]] = [
        {
            "opportunity_id": "b",
            "split": "TEST_BENIGN",
            "tenant_scope": holdout,
            "tenant_partition": "HOLDOUT",
        },
        {
            "opportunity_id": "a",
            "split": "TRAIN_NORMAL",
            "tenant_scope": development,
            "tenant_partition": "DEVELOPMENT",
        },
    ]
    first = build_split_manifest({holdout: "HOLDOUT", development: "DEVELOPMENT"}, [], members)
    second = build_split_manifest(
        {development: "DEVELOPMENT", holdout: "HOLDOUT"}, [], list(reversed(members))
    )
    assert first == second
