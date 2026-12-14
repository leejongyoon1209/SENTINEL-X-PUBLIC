import json
import math
import random
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol, cast

import numpy as np
import torch
from sklearn.ensemble import IsolationForest
from torch import Tensor, nn
from torch.utils.data import DataLoader, TensorDataset

from .config import DeepModelConfig, IsolationForestConfig, ModelName
from .data import FloatArray


@dataclass(frozen=True)
class TrainingRecord:
    model_name: str
    seed: int
    device: str
    duration_seconds: float
    train_losses: tuple[float, ...]
    validation_losses: tuple[float, ...]
    selected_epoch: int
    parameter_count: int


@dataclass(frozen=True)
class ScoreOutput:
    scores: FloatArray
    feature_contributions: FloatArray
    temporal_contributions: FloatArray
    duration_seconds: float


class AnomalyModel(Protocol):
    name: ModelName

    def fit(self, train: FloatArray, validation: FloatArray) -> TrainingRecord: ...

    def score(self, values: FloatArray, batch_size: int) -> ScoreOutput: ...


def set_reproducible_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.use_deterministic_algorithms(True, warn_only=True)


class IsolationForestModel:
    name = ModelName.ISOLATION_FOREST

    def __init__(self, config: IsolationForestConfig, seed: int) -> None:
        self.config = config
        self.seed = seed
        self.estimator = IsolationForest(
            n_estimators=config.estimators,
            max_samples=config.max_samples,
            contamination=config.contamination,
            random_state=seed,
            n_jobs=1,
        )

    def fit(self, train: FloatArray, validation: FloatArray) -> TrainingRecord:
        del validation
        started = time.perf_counter()
        flattened = train.reshape(len(train), -1)
        self.estimator.fit(flattened)
        duration = time.perf_counter() - started
        return TrainingRecord(
            model_name=self.name.value,
            seed=self.seed,
            device="cpu",
            duration_seconds=duration,
            train_losses=(),
            validation_losses=(),
            selected_epoch=0,
            parameter_count=sum(tree.tree_.node_count for tree in self.estimator.estimators_),
        )

    def score(self, values: FloatArray, batch_size: int) -> ScoreOutput:
        del batch_size
        started = time.perf_counter()
        flattened = values.reshape(len(values), -1)
        scores = -self.estimator.score_samples(flattened)
        # Isolation Forest has no faithful native per-feature attribution. This is a
        # separately identified standardized behavioral-deviation summary.
        contributions = np.mean(np.abs(values), axis=1)
        temporal = np.mean(np.abs(values), axis=2)
        return ScoreOutput(
            scores=scores.astype(np.float32),
            feature_contributions=contributions.astype(np.float32),
            temporal_contributions=temporal.astype(np.float32),
            duration_seconds=time.perf_counter() - started,
        )


class LSTMAutoencoderNetwork(nn.Module):
    def __init__(self, feature_count: int, hidden_size: int, latent_size: int) -> None:
        super().__init__()
        self.encoder = nn.LSTM(feature_count, hidden_size, batch_first=True)
        self.to_latent = nn.Linear(hidden_size, latent_size)
        self.from_latent = nn.Linear(latent_size, hidden_size)
        self.decoder = nn.LSTM(hidden_size, hidden_size, batch_first=True)
        self.output = nn.Linear(hidden_size, feature_count)

    def forward(self, values: Tensor) -> Tensor:
        _, (hidden, _) = self.encoder(values)
        latent = self.to_latent(hidden[-1])
        decoded_seed = self.from_latent(latent).unsqueeze(1).repeat(1, values.shape[1], 1)
        decoded, _ = self.decoder(decoded_seed)
        return cast(Tensor, self.output(decoded))


class PositionalEncoding(nn.Module):
    def __init__(self, dimension: int, max_length: int) -> None:
        super().__init__()
        positions = torch.arange(max_length, dtype=torch.float32).unsqueeze(1)
        divisor = torch.exp(
            torch.arange(0, dimension, 2, dtype=torch.float32)
            * (-math.log(10_000.0) / dimension)
        )
        encoding = torch.zeros(max_length, dimension, dtype=torch.float32)
        encoding[:, 0::2] = torch.sin(positions * divisor)
        encoding[:, 1::2] = torch.cos(positions * divisor[: encoding[:, 1::2].shape[1]])
        self.encoding: Tensor
        self.register_buffer("encoding", encoding.unsqueeze(0), persistent=False)

    def forward(self, values: Tensor) -> Tensor:
        return values + self.encoding[:, : values.shape[1]]


class TranADNetwork(nn.Module):
    """Repository-compatible TranAD with paper-style two-phase self-conditioning."""

    def __init__(self, feature_count: int, horizon: int, feedforward: int) -> None:
        super().__init__()
        dimension = 2 * feature_count
        self.feature_count = feature_count
        self.positional = PositionalEncoding(dimension, horizon)
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=dimension,
            nhead=feature_count,
            dim_feedforward=feedforward,
            dropout=0.1,
            batch_first=True,
        )
        self.encoder = nn.TransformerEncoder(encoder_layer, num_layers=1)
        decoder_layer_one = nn.TransformerDecoderLayer(
            d_model=dimension,
            nhead=feature_count,
            dim_feedforward=feedforward,
            dropout=0.1,
            batch_first=True,
        )
        decoder_layer_two = nn.TransformerDecoderLayer(
            d_model=dimension,
            nhead=feature_count,
            dim_feedforward=feedforward,
            dropout=0.1,
            batch_first=True,
        )
        self.decoder_one = nn.TransformerDecoder(decoder_layer_one, num_layers=1)
        self.decoder_two = nn.TransformerDecoder(decoder_layer_two, num_layers=1)
        self.output = nn.Sequential(nn.Linear(dimension, feature_count), nn.Sigmoid())

    def _encode(self, source: Tensor, focus: Tensor) -> Tensor:
        combined = torch.cat((source, focus), dim=-1) * math.sqrt(self.feature_count)
        return cast(Tensor, self.encoder(self.positional(combined)))

    def _decode(self, decoder: nn.Module, memory: Tensor, target: Tensor) -> Tensor:
        doubled_target = target.repeat(1, 1, 2)
        return cast(Tensor, self.output(decoder(doubled_target, memory)))

    def forward(self, source: Tensor) -> tuple[Tensor, Tensor, Tensor]:
        target = source[:, -1:, :]
        zero_memory = self._encode(source, torch.zeros_like(source))
        first = self._decode(self.decoder_one, zero_memory, target)
        second_zero = self._decode(self.decoder_two, zero_memory, target)
        focused_memory = self._encode(source, (first - source) ** 2)
        second_focused = self._decode(self.decoder_two, focused_memory, target)
        return first, second_zero, second_focused


class DeepAnomalyModel:
    def __init__(
        self,
        name: ModelName,
        feature_count: int,
        horizon: int,
        config: DeepModelConfig,
        seed: int,
        device: str,
    ) -> None:
        if name not in {ModelName.LSTM_AUTOENCODER, ModelName.TRANAD}:
            raise ValueError("DeepAnomalyModel requires LSTM AE or TranAD")
        self.name = name
        self.feature_count = feature_count
        self.horizon = horizon
        self.config = config
        self.seed = seed
        self.device = torch.device(device)
        set_reproducible_seed(seed)
        if name is ModelName.LSTM_AUTOENCODER:
            self.network: nn.Module = LSTMAutoencoderNetwork(
                feature_count, config.hidden_size, config.latent_size
            )
        else:
            self.network = TranADNetwork(feature_count, horizon, config.transformer_feedforward)
        self.network.to(self.device)

    def fit(self, train: FloatArray, validation: FloatArray) -> TrainingRecord:
        set_reproducible_seed(self.seed)
        generator = torch.Generator().manual_seed(self.seed)
        loader = DataLoader(
            TensorDataset(torch.from_numpy(train)),
            batch_size=self.config.batch_size,
            shuffle=True,
            generator=generator,
        )
        optimizer = torch.optim.Adam(self.network.parameters(), lr=self.config.learning_rate)
        train_losses: list[float] = []
        validation_losses: list[float] = []
        best_state: dict[str, Tensor] | None = None
        best_validation = math.inf
        best_epoch = 0
        stale_epochs = 0
        started = time.perf_counter()
        for epoch in range(1, self.config.epochs + 1):
            self.network.train()
            running = 0.0
            count = 0
            for (batch,) in loader:
                batch = batch.to(self.device)
                optimizer.zero_grad(set_to_none=True)
                loss = self._training_loss(batch, epoch)
                loss.backward()  # type: ignore[no-untyped-call]
                optimizer.step()
                running += float(loss.detach().cpu()) * len(batch)
                count += len(batch)
            train_losses.append(running / max(count, 1))
            validation_loss = float(self._score_tensor(validation).scores.mean())
            validation_losses.append(validation_loss)
            if validation_loss < best_validation - 1e-8:
                best_validation = validation_loss
                best_epoch = epoch
                best_state = {
                    key: value.detach().cpu().clone()
                    for key, value in self.network.state_dict().items()
                }
                stale_epochs = 0
            else:
                stale_epochs += 1
                if stale_epochs >= self.config.patience:
                    break
        if best_state is None:
            raise RuntimeError("deep-model training produced no validation checkpoint")
        self.network.load_state_dict(best_state)
        return TrainingRecord(
            model_name=self.name.value,
            seed=self.seed,
            device=str(self.device),
            duration_seconds=time.perf_counter() - started,
            train_losses=tuple(train_losses),
            validation_losses=tuple(validation_losses),
            selected_epoch=best_epoch,
            parameter_count=sum(parameter.numel() for parameter in self.network.parameters()),
        )

    def _training_loss(self, batch: Tensor, epoch: int) -> Tensor:
        if self.name is ModelName.LSTM_AUTOENCODER:
            reconstruction = self.network(batch)
            return torch.mean((reconstruction - batch) ** 2)
        first, second_zero, second_focused = self.network(batch)
        target = batch[:, -1:, :]
        alpha = 1.0 / epoch
        first_loss = alpha * torch.mean((first - target) ** 2) + (1 - alpha) * torch.mean(
            (second_focused - target) ** 2
        )
        second_loss = alpha * torch.mean((second_zero - target) ** 2) - (
            1 - alpha
        ) * torch.mean((second_focused - target) ** 2)
        return first_loss + second_loss

    def score(self, values: FloatArray, batch_size: int) -> ScoreOutput:
        started = time.perf_counter()
        score_parts: list[FloatArray] = []
        contribution_parts: list[FloatArray] = []
        temporal_parts: list[FloatArray] = []
        for offset in range(0, len(values), batch_size):
            output = self._score_tensor(values[offset : offset + batch_size])
            score_parts.append(output.scores)
            contribution_parts.append(output.feature_contributions)
            temporal_parts.append(output.temporal_contributions)
        return ScoreOutput(
            scores=np.concatenate(score_parts) if score_parts else np.empty(0, dtype=np.float32),
            feature_contributions=(
                np.concatenate(contribution_parts)
                if contribution_parts
                else np.empty((0, self.feature_count), dtype=np.float32)
            ),
            temporal_contributions=(
                np.concatenate(temporal_parts)
                if temporal_parts
                else np.empty((0, self.horizon), dtype=np.float32)
            ),
            duration_seconds=time.perf_counter() - started,
        )

    def _score_tensor(self, values: FloatArray) -> ScoreOutput:
        self.network.eval()
        started = time.perf_counter()
        with torch.no_grad():
            batch = torch.from_numpy(values).to(self.device)
            if self.name is ModelName.LSTM_AUTOENCODER:
                reconstructed = self.network(batch)
                errors = (reconstructed - batch) ** 2
                contributions = torch.mean(errors, dim=1)
                temporal = torch.mean(errors, dim=2)
            else:
                first, _, second_focused = self.network(batch)
                target = batch[:, -1:, :]
                contributions = torch.squeeze(
                    0.5 * (first - target) ** 2 + 0.5 * (second_focused - target) ** 2,
                    dim=1,
                )
                temporal = torch.mean(contributions, dim=1, keepdim=True)
            scores = torch.mean(contributions, dim=1)
        return ScoreOutput(
            scores=scores.detach().cpu().numpy().astype(np.float32),
            feature_contributions=contributions.detach().cpu().numpy().astype(np.float32),
            temporal_contributions=temporal.detach().cpu().numpy().astype(np.float32),
            duration_seconds=time.perf_counter() - started,
        )

    def save(self, path: Path, metadata: dict[str, object]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save(
            {"state_dict": self.network.state_dict(), "metadata": metadata},
            path,
        )

    def load(self, path: Path) -> dict[str, object]:
        payload: dict[str, Any] = torch.load(path, map_location=self.device, weights_only=False)
        self.network.load_state_dict(payload["state_dict"])
        metadata = payload["metadata"]
        if not isinstance(metadata, dict):
            raise TypeError("checkpoint metadata is not an object")
        return {str(key): value for key, value in metadata.items()}

    def metadata_json(self, training: TrainingRecord) -> str:
        return json.dumps(asdict(training), sort_keys=True, separators=(",", ":"))


def default_device() -> str:
    return "cuda" if torch.cuda.is_available() else "cpu"


def model_artifact_size(path: Path) -> int:
    return path.stat().st_size
