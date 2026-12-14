import json
from collections.abc import Iterator
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, cast

import numpy as np
import numpy.typing as npt
import pyarrow.parquet as pq

from sentinel_dataset.builder import hash_file, hash_value

from .config import ExperimentConfig, View
from .features import assert_leakage_safe, feature_names

FloatArray = npt.NDArray[np.float32]
IntArray = npt.NDArray[np.int64]


@dataclass(frozen=True)
class DatasetProvenance:
    version: str
    fingerprint: str
    split_manifest_hash: str
    generation_git_sha: str
    status: str
    quality_status: str


@dataclass(frozen=True)
class AttackEpisodeRecord:
    episode_id: str
    tenant_id: str
    benchmark_class: str
    condition_id: str
    attack_start: np.datetime64
    attribution_end: np.datetime64


@dataclass
class SequenceDataset:
    view: View
    horizon: int
    feature_names: tuple[str, ...]
    feature_rows: FloatArray
    data_states: npt.NDArray[np.str_]
    first_rows: IntArray
    last_rows: IntArray
    sequence_ids: npt.NDArray[np.str_]
    tenant_ids: npt.NDArray[np.str_]
    window_starts: npt.NDArray[np.datetime64]
    window_ends: npt.NDArray[np.datetime64]
    base_splits: npt.NDArray[np.str_]
    evaluation_splits: npt.NDArray[np.str_]
    benchmark_classes: npt.NDArray[np.str_]
    episode_ids: npt.NDArray[np.object_]
    condition_ids: npt.NDArray[np.object_]
    time_since_episode_start_seconds: npt.NDArray[np.float64]

    def __post_init__(self) -> None:
        count = len(self.first_rows)
        arrays = (
            self.last_rows,
            self.sequence_ids,
            self.tenant_ids,
            self.window_starts,
            self.window_ends,
            self.base_splits,
            self.evaluation_splits,
            self.benchmark_classes,
            self.episode_ids,
            self.condition_ids,
            self.time_since_episode_start_seconds,
        )
        if any(len(value) != count for value in arrays):
            raise ValueError("sequence index and label columns must remain row aligned")
        if not np.all(self.last_rows - self.first_rows == self.horizon - 1):
            raise ValueError("sequence row span does not match configured horizon")
        assert_leakage_safe(self.feature_names)
        if not np.isfinite(self.feature_rows).all():
            raise ValueError("feature table contains non-finite values")
        states = set(np.unique(self.data_states).tolist())
        if not states.issubset({"OBSERVED", "NO_ACTIVITY"}):
            raise ValueError(f"unexpected data-state semantics: {sorted(states)}")

    def indices(self, split: str) -> IntArray:
        return np.flatnonzero(self.evaluation_splits == split).astype(np.int64)

    def deterministic_sample(self, split: str, limit: int, seed: int) -> IntArray:
        indexes = self.indices(split)
        if len(indexes) <= limit:
            return indexes
        generator = np.random.default_rng(seed)
        return np.sort(generator.choice(indexes, size=limit, replace=False)).astype(np.int64)

    def raw_batch(self, indexes: IntArray) -> FloatArray:
        offsets = np.arange(self.horizon, dtype=np.int64)
        row_indexes = self.first_rows[indexes, None] + offsets[None, :]
        return cast(FloatArray, self.feature_rows[row_indexes])

    def batches(self, indexes: IntArray, batch_size: int) -> Iterator[tuple[IntArray, FloatArray]]:
        for offset in range(0, len(indexes), batch_size):
            selection = indexes[offset : offset + batch_size]
            yield selection, self.raw_batch(selection)


class FrozenDataset:
    def __init__(self, root: Path, config: ExperimentConfig) -> None:
        self.root = root
        self.config = config
        self.manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        self.fingerprint = json.loads((root / "fingerprint.json").read_text(encoding="utf-8"))
        self.split_manifest = json.loads(
            (root / "splits" / "split-manifest.json").read_text(encoding="utf-8")
        )

    def verify(self, *, verify_all_files: bool = True) -> DatasetProvenance:
        split_hash = hash_file(self.root / "splits" / "split-manifest.json")
        recorded = str(self.fingerprint["dataset_fingerprint"])
        if self.manifest.get("status") != "FROZEN":
            raise ValueError("Dataset v1 manifest is not FROZEN")
        if self.manifest.get("quality_status") != "PASS":
            raise ValueError("Dataset v1 quality status is not PASS")
        if self.manifest.get("dataset_version") != self.config.dataset_version:
            raise ValueError("Dataset version differs from experiment configuration")
        if recorded != self.config.dataset_fingerprint:
            raise ValueError("Dataset fingerprint differs from experiment configuration")
        if split_hash != self.config.split_manifest_hash:
            raise ValueError("split manifest hash differs from experiment configuration")
        if self.split_manifest.get("training_attack_count") != 0:
            raise ValueError("training split contains attack labels")
        if self.split_manifest.get("threshold_calibration_attack_count") != 0:
            raise ValueError("threshold calibration contains attack labels")
        if self.split_manifest.get("rule_evasion_in_calibration") is not False:
            raise ValueError("rule-evasion labels leaked into calibration")
        if verify_all_files:
            mismatches = [
                relative
                for relative, expected in self.fingerprint["file_hashes"].items()
                if hash_file(self.root / relative) != expected
            ]
            if mismatches:
                raise ValueError(f"frozen Dataset v1 files changed: {mismatches}")
            computed = hash_value(
                {
                    "dataset_version": self.manifest["dataset_version"],
                    "generation_config_hash": self.manifest["generation_config_hash"],
                    "rule_configuration_hash": self.manifest["rule_configuration_hash"],
                    "files": self.fingerprint["file_hashes"],
                }
            )
            if computed != recorded:
                raise ValueError("Dataset v1 logical fingerprint does not reproduce")
        return DatasetProvenance(
            version=str(self.manifest["dataset_version"]),
            fingerprint=recorded,
            split_manifest_hash=split_hash,
            generation_git_sha=str(self.manifest["git_sha"]),
            status=str(self.manifest["status"]),
            quality_status=str(self.manifest["quality_status"]),
        )

    def load(self, view: View, horizon: int) -> SequenceDataset:
        if horizon not in self.config.horizons:
            raise ValueError("horizon is not part of the frozen experiment design")
        names = feature_names(view)
        feature_path = self.root / "features" / f"{view.value}.parquet"
        feature_schema = pq.read_schema(feature_path)  # type: ignore[no-untyped-call]
        missing = sorted(set(names).difference(feature_schema.names))
        if missing:
            raise ValueError(f"Dataset v1 feature schema is missing {missing}")
        entity_columns = ["tenant_id", "window_start"]
        if view is View.SOURCE:
            entity_columns.append("source_ip")
        feature_table = pq.read_table(  # type: ignore[no-untyped-call]
            feature_path, columns=[*entity_columns, "data_state", *names]
        )
        feature_matrix = np.column_stack(
            [
                np.asarray(feature_table.column(name).to_numpy(zero_copy_only=False))
                for name in names
            ]
        ).astype(np.float32)
        states = np.asarray(feature_table.column("data_state").to_pylist(), dtype=str)

        index_path = self.root / "sequences" / view.value / f"horizon-{horizon}-index.parquet"
        index_columns = [
            "sequence_id",
            "tenant_id",
            "window_start",
            "window_end",
            "base_split",
            "first_feature_row",
            "last_feature_row",
        ]
        if view is View.SOURCE:
            index_columns.append("source_ip")
        indexes = pq.read_table(  # type: ignore[no-untyped-call]
            index_path, columns=index_columns
        )
        label_path = self.root / "labels" / view.value / f"horizon-{horizon}-labels.parquet"
        labels = pq.read_table(  # type: ignore[no-untyped-call]
            label_path,
            columns=[
                "sequence_id",
                "evaluation_split",
                "benchmark_class",
                "episode_id",
                "condition_id",
                "time_since_attack_start_seconds",
            ],
        )
        index_sequence_ids = np.asarray(indexes.column("sequence_id").to_pylist(), dtype=str)
        label_sequence_ids = np.asarray(labels.column("sequence_id").to_pylist(), dtype=str)
        if not np.array_equal(index_sequence_ids, label_sequence_ids):
            raise ValueError("sequence labels do not align with the frozen index")
        dataset = SequenceDataset(
            view=view,
            horizon=horizon,
            feature_names=names,
            feature_rows=feature_matrix,
            data_states=states,
            first_rows=np.asarray(
                indexes.column("first_feature_row").to_numpy(zero_copy_only=False),
                dtype=np.int64,
            ),
            last_rows=np.asarray(
                indexes.column("last_feature_row").to_numpy(zero_copy_only=False),
                dtype=np.int64,
            ),
            sequence_ids=index_sequence_ids,
            tenant_ids=np.asarray(indexes.column("tenant_id").to_pylist(), dtype=str),
            window_starts=np.asarray(
                indexes.column("window_start").to_numpy(zero_copy_only=False)
            ),
            window_ends=np.asarray(indexes.column("window_end").to_numpy(zero_copy_only=False)),
            base_splits=np.asarray(indexes.column("base_split").to_pylist(), dtype=str),
            evaluation_splits=np.asarray(
                labels.column("evaluation_split").to_pylist(), dtype=str
            ),
            benchmark_classes=np.asarray(
                labels.column("benchmark_class").to_pylist(), dtype=str
            ),
            episode_ids=np.asarray(labels.column("episode_id").to_pylist(), dtype=object),
            condition_ids=np.asarray(labels.column("condition_id").to_pylist(), dtype=object),
            time_since_episode_start_seconds=np.asarray(
                [
                    float(value) if value is not None else np.nan
                    for value in labels.column("time_since_attack_start_seconds").to_pylist()
                ],
                dtype=np.float64,
            ),
        )
        self._assert_sequence_boundaries(dataset, indexes, feature_table)
        self._assert_split_isolation(dataset)
        return dataset

    def attack_episodes(self) -> tuple[AttackEpisodeRecord, ...]:
        table = pq.read_table(  # type: ignore[no-untyped-call]
            self.root / "labels" / "attack-episodes.parquet",
            columns=[
                "episode_id",
                "tenant_id",
                "benchmark_class",
                "condition_id",
                "attack_start",
                "attribution_end",
            ],
        )
        return tuple(
            AttackEpisodeRecord(
                episode_id=str(row["episode_id"]),
                tenant_id=str(row["tenant_id"]),
                benchmark_class=str(row["benchmark_class"]),
                condition_id=str(row["condition_id"]),
                attack_start=np.datetime64(row["attack_start"].replace(tzinfo=None), "us"),
                attribution_end=np.datetime64(
                    row["attribution_end"].replace(tzinfo=None), "us"
                ),
            )
            for row in table.to_pylist()
        )

    def _assert_split_isolation(self, dataset: SequenceDataset) -> None:
        holdout = {str(value) for value in self.split_manifest["holdout_tenant_ids"]}
        train_tenants = set(dataset.tenant_ids[dataset.base_splits == "TRAIN_BENIGN"].tolist())
        if train_tenants.intersection(holdout):
            raise ValueError("holdout tenant leaked into training sequences")
        holdout_indexes = dataset.base_splits == "TEST_HOLDOUT_BENIGN"
        if not set(dataset.tenant_ids[holdout_indexes].tolist()).issubset(holdout):
            raise ValueError("holdout split contains a development tenant")

    @staticmethod
    def _assert_sequence_boundaries(
        dataset: SequenceDataset, indexes: object, feature_table: object
    ) -> None:
        index_table = cast(Any, indexes)
        features = cast(Any, feature_table)
        first = dataset.first_rows
        last = dataset.last_rows
        feature_tenants = np.asarray(features.column("tenant_id").to_pylist(), dtype=str)
        if not (
            np.array_equal(dataset.tenant_ids, feature_tenants[first])
            and np.array_equal(dataset.tenant_ids, feature_tenants[last])
        ):
            raise ValueError("sequence crosses a tenant boundary")
        if dataset.view is View.SOURCE:
            sequence_sources = np.asarray(index_table.column("source_ip").to_pylist(), dtype=str)
            feature_sources = np.asarray(features.column("source_ip").to_pylist(), dtype=str)
            if not (
                np.array_equal(sequence_sources, feature_sources[first])
                and np.array_equal(sequence_sources, feature_sources[last])
            ):
                raise ValueError("source sequence crosses an identity boundary")
        feature_times = np.asarray(features.column("window_start").to_numpy(zero_copy_only=False))
        expected_span = np.timedelta64((dataset.horizon - 1) * 5, "m")
        if not np.all(feature_times[last] - feature_times[first] == expected_span):
            raise ValueError("sequence crosses a gap or non-canonical window")
        if not np.array_equal(dataset.window_starts, feature_times[first]):
            raise ValueError("sequence start does not match its first feature row")
        if not np.array_equal(dataset.window_ends, feature_times[last] + np.timedelta64(5, "m")):
            raise ValueError("sequence end does not match its final feature window")


def stable_array_hash(value: npt.NDArray[np.generic]) -> str:
    contiguous = np.ascontiguousarray(value)
    return sha256(contiguous.tobytes()).hexdigest()
