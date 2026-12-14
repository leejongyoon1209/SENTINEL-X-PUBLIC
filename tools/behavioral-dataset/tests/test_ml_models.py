from pathlib import Path

import numpy as np
import pytest

from sentinel_dataset.ml.config import DeepModelConfig, IsolationForestConfig, ModelName
from sentinel_dataset.ml.models import DeepAnomalyModel, IsolationForestModel


def benign_sequences(seed: int = 42) -> np.ndarray:
    generator = np.random.default_rng(seed)
    return generator.normal(size=(32, 6, 3)).astype(np.float32)


def test_isolation_forest_seed_and_scores_are_deterministic() -> None:
    train = benign_sequences()
    first = IsolationForestModel(IsolationForestConfig(estimators=10, max_samples=16), 82001)
    second = IsolationForestModel(IsolationForestConfig(estimators=10, max_samples=16), 82001)
    first.fit(train, train)
    second.fit(train, train)
    first_scores = first.score(train, 32)
    second_scores = second.score(train, 32)
    assert np.array_equal(first_scores.scores, second_scores.scores)
    assert first_scores.feature_contributions.shape == (32, 3)
    assert first_scores.temporal_contributions.shape == (32, 6)
    assert np.isfinite(first_scores.scores).all()


@pytest.mark.parametrize("name", [ModelName.LSTM_AUTOENCODER, ModelName.TRANAD])
def test_deep_model_forward_train_score_and_checkpoint(
    tmp_path: Path, name: ModelName
) -> None:
    values = benign_sequences()
    config = DeepModelConfig(
        hidden_size=8,
        latent_size=4,
        transformer_feedforward=8,
        batch_size=8,
        epochs=1,
        patience=1,
        max_train_sequences=32,
        max_validation_sequences=32,
    )
    subject = DeepAnomalyModel(name, 3, 6, config, 82001, "cpu")
    training = subject.fit(values[:24], values[24:])
    output = subject.score(values, 8)
    assert training.selected_epoch == 1
    assert output.scores.shape == (32,)
    assert output.feature_contributions.shape == (32, 3)
    expected_temporal_width = 6 if name is ModelName.LSTM_AUTOENCODER else 1
    assert output.temporal_contributions.shape == (32, expected_temporal_width)
    assert np.isfinite(output.scores).all()
    checkpoint = tmp_path / f"{name.value}.pt"
    metadata = {"dataset_fingerprint": "frozen", "seed": 82001}
    subject.save(checkpoint, metadata)
    restored = DeepAnomalyModel(name, 3, 6, config, 82001, "cpu")
    assert restored.load(checkpoint) == metadata
    restored_output = restored.score(values, 8)
    assert np.allclose(output.scores, restored_output.scores)
