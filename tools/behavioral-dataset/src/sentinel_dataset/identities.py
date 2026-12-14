from hashlib import sha256
from random import Random
from uuid import UUID, uuid5

DATASET_NAMESPACE = UUID("87275b5f-a806-52ad-a553-2434115ed79a")


def derived_seed(root_seed: int, *parts: object) -> int:
    material = ":".join([str(root_seed), *(str(part) for part in parts)])
    return int.from_bytes(sha256(material.encode()).digest()[:8], "big")


def rng(root_seed: int, *parts: object) -> Random:
    return Random(derived_seed(root_seed, *parts))


def deterministic_uuid(dataset_version: str, *parts: object) -> UUID:
    return uuid5(DATASET_NAMESPACE, ":".join([dataset_version, *(str(part) for part in parts)]))


def synthetic_correlation(dataset_version: str, tenant: UUID, user: UUID) -> str:
    return sha256(f"synthetic:{dataset_version}:{tenant}:{user}".encode()).hexdigest()
