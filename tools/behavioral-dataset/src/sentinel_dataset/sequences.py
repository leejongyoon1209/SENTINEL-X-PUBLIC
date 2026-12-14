from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import cast
from uuid import UUID

import pyarrow as pa
import pyarrow.parquet as pq

from .benchmark_models import AttackEpisode, BenchmarkClass, HardNegativeEpisode
from .identities import deterministic_uuid
from .splits import SplitPolicy


def _write(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(rows), path, compression="zstd")  # type: ignore[no-untyped-call]


class _ParquetBatchWriter:
    def __init__(
        self,
        path: Path,
        batch_size: int = 10_000,
        schema: pa.Schema | None = None,
    ) -> None:
        self._path = path
        self._batch_size = batch_size
        self._schema = schema
        self._rows: list[dict[str, object]] = []
        self._writer: pq.ParquetWriter | None = None
        self.count = 0

    def append(self, row: dict[str, object]) -> None:
        self._rows.append(row)
        self.count += 1
        if len(self._rows) >= self._batch_size:
            self.flush()

    def flush(self) -> None:
        if not self._rows:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        table = pa.Table.from_pylist(self._rows, schema=self._schema)
        if self._writer is None:
            self._writer = pq.ParquetWriter(  # type: ignore[no-untyped-call]
                self._path, table.schema, compression="zstd"
            )
        self._writer.write_table(table)  # type: ignore[no-untyped-call]
        self._rows.clear()

    def close(self) -> None:
        self.flush()
        if self._writer is None:
            _write(self._path, [{"sequence_count": 0}])
        else:
            self._writer.close()  # type: ignore[no-untyped-call]


def _interval_overlap(
    starts: list[datetime], episode_start: datetime, episode_end: datetime
) -> list[int]:
    window = timedelta(minutes=5)
    return [
        index
        for index, start in enumerate(starts)
        if start < episode_end and start + window > episode_start
    ]


def _range_overlap[Episode: (AttackEpisode, HardNegativeEpisode)](
    index: tuple[list[datetime], list[datetime], list[Episode]],
    sequence_start: datetime,
    sequence_end: datetime,
) -> list[Episode]:
    starts, ends, episodes = index
    left = bisect_right(ends, sequence_start)
    right = bisect_left(starts, sequence_end)
    return episodes[left:right]


def build_sequences(
    dataset_version: str,
    view: str,
    rows: list[dict[str, object]],
    horizons: tuple[int, ...],
    policy: SplitPolicy,
    attacks: list[AttackEpisode],
    hard_negatives: list[HardNegativeEpisode],
    output: Path,
) -> dict[str, int]:
    entity_keys = ("tenant_id",) if view == "tenant" else ("tenant_id", "source_ip")
    grouped: dict[tuple[str, ...], list[tuple[int, dict[str, object]]]] = defaultdict(list)
    for row_index, row in enumerate(rows):
        grouped[tuple(str(row[key]) for key in entity_keys)].append((row_index, row))
    attacks_by_tenant: dict[str, list[AttackEpisode]] = defaultdict(list)
    hard_by_tenant: dict[str, list[HardNegativeEpisode]] = defaultdict(list)
    for attack_episode in attacks:
        attacks_by_tenant[str(attack_episode.tenant_id)].append(attack_episode)
    for hard_episode in hard_negatives:
        hard_by_tenant[str(hard_episode.tenant_id)].append(hard_episode)
    attack_indexes: dict[
        str, tuple[list[datetime], list[datetime], list[AttackEpisode]]
    ] = {}
    for tenant_id, episodes in attacks_by_tenant.items():
        ordered_attacks = sorted(episodes, key=lambda episode: episode.attack_start)
        attack_indexes[tenant_id] = (
            [episode.attack_start for episode in ordered_attacks],
            [episode.attack_end for episode in ordered_attacks],
            ordered_attacks,
        )
    hard_indexes: dict[
        str, tuple[list[datetime], list[datetime], list[HardNegativeEpisode]]
    ] = {}
    for hard_tenant_id, hard_episodes in hard_by_tenant.items():
        ordered_hard = sorted(hard_episodes, key=lambda episode: episode.start)
        hard_indexes[hard_tenant_id] = (
            [episode.start for episode in ordered_hard],
            [episode.end for episode in ordered_hard],
            ordered_hard,
        )
    counts: dict[str, int] = {}
    for horizon in horizons:
        index_writer = _ParquetBatchWriter(
            output / view / f"horizon-{horizon}-index.parquet"
        )
        label_writer = _ParquetBatchWriter(
            output.parent / "labels" / view / f"horizon-{horizon}-labels.parquet",
            schema=pa.schema(
                [
                    ("sequence_id", pa.string()),
                    ("evaluation_split", pa.string()),
                    ("benchmark_class", pa.string()),
                    ("episode_id", pa.string()),
                    ("condition_id", pa.string()),
                    ("attack_overlap_windows", pa.int64()),
                    ("attack_overlap_fraction", pa.float64()),
                    ("time_since_attack_start_seconds", pa.float64()),
                    ("time_until_attack_end_seconds", pa.float64()),
                ]
            ),
        )
        for entity, group in sorted(grouped.items()):
            ordered = sorted(group, key=lambda item: cast(datetime, item[1]["window_start"]))
            for offset in range(len(ordered) - horizon + 1):
                selection = ordered[offset : offset + horizon]
                starts = [cast(datetime, item[1]["window_start"]) for item in selection]
                if any(
                    right - left != timedelta(minutes=5)
                    for left, right in pairwise(starts)
                ):
                    continue
                tenant_uuid = UUID(entity[0])
                base_splits = {
                    policy.base_split(tenant_uuid, timestamp) for timestamp in starts
                }
                if len(base_splits) != 1:
                    continue
                base_split = next(iter(base_splits))
                sequence_id = deterministic_uuid(
                    dataset_version, "sequence", view, horizon, *entity, starts[0]
                )
                index_writer.append(
                    {
                        "sequence_id": str(sequence_id),
                        "tenant_id": entity[0],
                        **({"source_ip": entity[1]} if view == "source" else {}),
                        "horizon_windows": horizon,
                        "window_start": starts[0],
                        "window_end": starts[-1] + timedelta(minutes=5),
                        "base_split": base_split,
                        "first_feature_row": selection[0][0],
                        "last_feature_row": selection[-1][0],
                    }
                )
                sequence_end = starts[-1] + timedelta(minutes=5)
                overlapping_attacks = _range_overlap(
                    attack_indexes.get(entity[0], ([], [], [])),
                    starts[0],
                    sequence_end,
                )
                overlapping_hard = _range_overlap(
                    hard_indexes.get(entity[0], ([], [], [])),
                    starts[0],
                    sequence_end,
                )
                if len(overlapping_attacks) > 1 or (overlapping_attacks and overlapping_hard):
                    raise ValueError("sequence overlaps multiple benchmark episodes")
                attack = overlapping_attacks[0] if overlapping_attacks else None
                hard = overlapping_hard[0] if overlapping_hard else None
                if attack:
                    overlap = _interval_overlap(starts, attack.attack_start, attack.attack_end)
                    evaluation_split = (
                        "TEST_KNOWN"
                        if attack.condition.benchmark_class == BenchmarkClass.KNOWN
                        else (
                            "TEST_EVASION_HOLDOUT_TENANT"
                            if tenant_uuid in policy.holdout_tenants
                            else "TEST_EVASION_SEEN_TENANT"
                        )
                    )
                    benchmark_class = attack.condition.benchmark_class.value
                    episode_id = str(attack.episode_id)
                    condition_id = attack.condition.condition_id
                    episode_start = attack.attack_start
                    episode_end = attack.attack_end
                elif hard:
                    overlap = _interval_overlap(starts, hard.start, hard.end)
                    evaluation_split = "TEST_HARD_NEGATIVE"
                    benchmark_class = "HARD_NEGATIVE"
                    episode_id = str(hard.episode_id)
                    condition_id = hard.scenario_id
                    episode_start = hard.start
                    episode_end = hard.end
                else:
                    overlap = []
                    evaluation_split = base_split
                    benchmark_class = "BENIGN"
                    episode_id = None
                    condition_id = None
                    episode_start = None
                    episode_end = None
                label_writer.append(
                    {
                        "sequence_id": str(sequence_id),
                        "evaluation_split": evaluation_split,
                        "benchmark_class": benchmark_class,
                        "episode_id": episode_id,
                        "condition_id": condition_id,
                        "attack_overlap_windows": len(overlap),
                        "attack_overlap_fraction": len(overlap) / horizon,
                        "time_since_attack_start_seconds": (
                            (starts[-1] - episode_start).total_seconds()
                            if episode_start and starts[-1] >= episode_start
                            else None
                        ),
                        "time_until_attack_end_seconds": (
                            (episode_end - starts[-1]).total_seconds()
                            if episode_end
                            else None
                        ),
                    }
                )
        index_writer.close()
        label_writer.close()
        counts[f"{view}_{horizon}"] = index_writer.count
    return counts
