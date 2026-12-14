"""Optional local backends for offline replay. All see only context tensors."""

import os

from adapter import FEATURES, require


def _channels(frame, *, complete=False):
    accept = all if complete else any
    return [i for i in range(len(FEATURES)) if accept(row[i] for row in frame.mask)]


def _spread(columns, values):
    result = [None] * len(FEATURES)
    for column, value in zip(columns, values, strict=True):
        result[column] = float(value)
    return tuple(result)


def _chronos(pipeline, frame):
    import numpy as np

    columns = _channels(frame)
    values = np.asarray([[row[i] for row in frame.values] for i in columns], dtype=np.float32)
    quantiles, _ = pipeline.predict_quantiles([{'target': values}], prediction_length=1,
                                              quantile_levels=[0.5])
    require(len(quantiles) == 1 and tuple(quantiles[0].shape) == (len(columns), 1, 1),
            'REPLAY_CHRONOS_OUTPUT_SHAPE')
    return _spread(columns, quantiles[0][:, 0, 0].tolist())


def _toto(model, torch, device, frame):
    columns = _channels(frame)
    mask = torch.tensor([[row[i] for row in frame.mask] for i in columns],
                        dtype=torch.bool, device=device).unsqueeze(0)
    # Zero is a placeholder underneath Toto's explicit false mask only.
    values = torch.tensor([[row[i] if row[i] is not None else 0.0 for row in frame.values]
                           for i in columns], dtype=torch.float32, device=device).unsqueeze(0)
    inputs = {'target': values, 'target_mask': mask,
              'series_ids': torch.tensor([columns], dtype=torch.long, device=device)}
    with torch.no_grad():
        quantiles = model.forecast(inputs, horizon=1, has_missing_values=not bool(mask.all().item()))
    require(tuple(quantiles.shape) == (9, 1, len(columns), 1), 'REPLAY_TOTO_OUTPUT_SHAPE')
    return _spread(columns, quantiles[4, 0, :, 0].tolist())


def _timesfm(model, frame):
    # TimesFM can interpolate missing cells. This comparison admits complete
    # channels only so it cannot silently impute a v2 UNKNOWN bucket.
    columns = _channels(frame, complete=True)
    if not columns:
        return _spread([], [])
    import numpy as np

    series = [np.asarray([row[i] for row in frame.values], dtype=np.float32) for i in columns]
    points, _ = model.forecast(horizon=1, inputs=series)
    require(tuple(points.shape) == (len(columns), 1), 'REPLAY_TIMESFM_OUTPUT_SHAPE')
    return _spread(columns, points[:, 0].tolist())


def load_predictor(model, checkpoint, expected_set, device):
    """Use a local checkpoint set independently pinned by the evaluator."""
    require(model != 'moment', 'REPLAY_MOMENT_FORECAST_HEAD_NOT_QUALIFIED')
    require(all(os.environ.get(name) == '1' for name in ('HF_HUB_OFFLINE', 'TRANSFORMERS_OFFLINE')),
            'REPLAY_OFFLINE_MODEL_LOADING_REQUIRED')
    from experiment import verify_set

    require(checkpoint.is_dir(), 'REPLAY_LOCAL_CHECKPOINT_DIRECTORY')
    verify_set(checkpoint, expected_set, complete=True)
    checkpoint = str(checkpoint.resolve(strict=True))
    if model == 'chronos2':
        from chronos import Chronos2Pipeline

        pipeline = Chronos2Pipeline.from_pretrained(checkpoint, device_map=device, local_files_only=True)
        return lambda frame: _chronos(pipeline, frame)
    if model == 'toto2':
        import torch
        from toto2 import Toto2Model

        pipeline = Toto2Model.from_pretrained(checkpoint, local_files_only=True).to(device).eval()
        return lambda frame: _toto(pipeline, torch, device, frame)
    require(model == 'timesfm25', 'REPLAY_MODEL_NAME')
    import timesfm

    pipeline = timesfm.TimesFM_2p5_200M_torch.from_pretrained(checkpoint, torch_compile=False)
    pipeline.compile(timesfm.ForecastConfig(max_context=60, max_horizon=1, normalize_inputs=True,
                                             use_continuous_quantile_head=True, fix_quantile_crossing=True))
    return lambda frame: _timesfm(pipeline, frame)
