import json
from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel_dataset.builder import hash_value


class View(StrEnum):
    SOURCE = "source"
    TENANT = "tenant"


class ModelName(StrEnum):
    ISOLATION_FOREST = "isolation_forest"
    LSTM_AUTOENCODER = "lstm_autoencoder"
    TRANAD = "tranad"


class IsolationForestConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    estimators: int = Field(default=100, gt=0)
    max_samples: int = Field(default=8192, gt=0)
    contamination: str = "auto"


class DeepModelConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    hidden_size: int = Field(default=24, gt=0)
    latent_size: int = Field(default=12, gt=0)
    transformer_feedforward: int = Field(default=32, gt=0)
    learning_rate: float = Field(default=0.001, gt=0)
    batch_size: int = Field(default=256, gt=0)
    epochs: int = Field(default=4, gt=0)
    patience: int = Field(default=2, gt=0)
    max_train_sequences: int = Field(default=8192, gt=0)
    max_validation_sequences: int = Field(default=4096, gt=0)


class ExperimentConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = "task-8.2-v1"
    dataset_version: str = "behavioral-auth-v1"
    dataset_fingerprint: str
    split_manifest_hash: str
    views: tuple[View, ...] = (View.SOURCE, View.TENANT)
    horizons: tuple[int, ...] = (6, 12, 24)
    models: tuple[ModelName, ...] = (
        ModelName.ISOLATION_FOREST,
        ModelName.LSTM_AUTOENCODER,
        ModelName.TRANAD,
    )
    ablation_seed: int = Field(default=82001, gt=0)
    final_seeds: tuple[int, ...] = (82001, 82002, 82003, 82004, 82005)
    operating_fprs: tuple[float, ...] = (0.005, 0.01, 0.02)
    inference_batch_size: int = Field(default=2048, gt=0)
    isolation_forest: IsolationForestConfig = IsolationForestConfig()
    deep: DeepModelConfig = DeepModelConfig()

    @model_validator(mode="after")
    def experiment_invariants(self) -> "ExperimentConfig":
        if self.horizons != (6, 12, 24):
            raise ValueError("Task 8.2 horizon ablation must remain 6/12/24 windows")
        if len(self.final_seeds) < 5 or len(set(self.final_seeds)) != len(self.final_seeds):
            raise ValueError("final deep-model evaluation requires five distinct seeds")
        if self.ablation_seed not in self.final_seeds:
            raise ValueError("ablation seed must be one of the reported final seeds")
        if any(not 0 < value < 1 for value in self.operating_fprs):
            raise ValueError("operating FPRs must be fractions between zero and one")
        return self

    def stable_payload(self) -> dict[str, object]:
        return self.model_dump(mode="json")

    @property
    def configuration_hash(self) -> str:
        return hash_value(self.stable_payload())

    def canonical_json(self) -> str:
        return json.dumps(self.stable_payload(), sort_keys=True, separators=(",", ":"))


def load_experiment_config(path: Path) -> ExperimentConfig:
    return ExperimentConfig.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
