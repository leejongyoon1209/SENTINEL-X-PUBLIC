from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from adapter import AdapterError, ContextFrame, FEATURES, TargetFrame
from compare_replay import compare
from research_models import _chronos, _timesfm, _toto
from research_replay import ScoringTarget, persistence, run_forecast, score
from sentinel_dataset_v2.canonical import format_utc


D = datetime(2026, 11, 17, 12, tzinfo=UTC)
WIDTH = len(FEATURES)


@pytest.fixture
def frames():
    values = (3.0,) + (None,) * (WIDTH - 1)
    states = ('OBSERVED',) + ('UNKNOWN',) * (WIDTH - 1)
    mask = (True,) + (False,) * (WIDTH - 1)
    ctx = ContextFrame((values,) * 60, (states,) * 60, (mask,) * 60, tuple(range(-3600, 0, 60)))
    target = TargetFrame(((5.0,) + values[1:],), (states,), (mask,))
    return ctx, ScoringTarget('PUBLIC_SYNTHETIC', '2'*64, format_utc(D), 'V2-F1-CRED', target)


def forecast(ctx, decision=D):
    return run_forecast(ctx, persistence, origin='PUBLIC_SYNTHETIC', model='persistence',
                        model_sha256='1'*64, context_sha256='2'*64, decision=decision)


def test_context_only_and_masked_per_source_attack_denominators(frames):
    ctx, target = frames
    receipt = forecast(ctx)
    result = score(((receipt, target),), as_of=datetime.now(UTC))
    assert result['formal_eligible'] is False
    groups = {group['feature']: group for group in result['groups']}
    assert len(groups) == WIDTH
    assert groups[FEATURES[0]]['scored'] == 1 and groups[FEATURES[0]]['mae'] == 2
    assert groups[FEATURES[0]]['cohort'] == 'V2-F1-CRED'
    assert groups[FEATURES[-1]]['scored'] == 0 and groups[FEATURES[-1]]['mae'] is None
    assert groups[FEATURES[-1]]['available'] == {'UNKNOWN': 1}


def test_target_pin_and_duplicate_fail_closed(frames):
    ctx, target = frames
    receipt = forecast(ctx)
    with pytest.raises(AdapterError, match='REPLAY_SCORING_BINDING'):
        score(((receipt, replace(target, context_sha256='a'*64)),), as_of=datetime.now(UTC))
    with pytest.raises(AdapterError, match='REPLAY_DUPLICATE_SCORE'):
        score(((receipt, target), (receipt, target)), as_of=datetime.now(UTC))


def test_paired_comparison_masks_every_arm_together(frames):
    ctx, target = frames
    base = forecast(ctx)
    missing = replace(base, model='timesfm25', model_sha256='3'*64, point=(None,)*WIDTH)
    observed = replace(missing, point=(4.0,)+(None,)*(WIDTH-1))
    def reports(arm):
        out = compare(((base,target),(arm,target)),as_of=datetime.now(UTC))
        return {row['model']:row for row in out['groups'] if row['feature']==FEATURES[0]}
    assert all(r['paired_scored']==0 for r in reports(missing).values())
    actual = reports(observed)
    assert actual['persistence']['paired_mae']==2.0 and actual['timesfm25']['paired_mae']==1.0
    with pytest.raises(AdapterError, match='REPLAY_PAIRED_TARGET_CHANGED'):
        compare(((base,target),(observed,replace(target,cohort='BENIGN'))),as_of=datetime.now(UTC))


def test_pre_cutoff_scoring_and_nonfinite_prediction_rejected(frames):
    ctx, target = frames
    receipt = replace(forecast(ctx), created_at=format_utc(D))
    with pytest.raises(AdapterError, match='REPLAY_SCORE_BEFORE_CUTOFF'):
        score(((receipt, target),), as_of=D + timedelta(seconds=179))
    with pytest.raises(AdapterError, match='REPLAY_FORECAST_SHAPE'):
        run_forecast(ctx, lambda _ctx: (float('nan'),) * WIDTH, origin='PUBLIC_SYNTHETIC', model='persistence',
                     model_sha256='1'*64, context_sha256='2'*64, decision=D)


def test_train_manifest_cannot_route_official_or_target_through_replay(frames):
    ctx, target = frames
    with pytest.raises(AdapterError, match='REPLAY_FORECAST_BINDING'):
        run_forecast(ctx, persistence, origin='OFFICIAL_DATASET_V2', model='persistence', model_sha256='1'*64,
                     context_sha256='2'*64, decision=D)
    with pytest.raises(AdapterError, match='CONTEXT_ONLY_REQUIRED'):
        forecast(target.frame)


def with_partial_channel(ctx):
    values, states, masks = list(ctx.values), list(ctx.availability), list(ctx.mask)
    values[0] = (values[0][0], 1.0, *values[0][2:])
    states[0] = (states[0][0], 'OBSERVED', *states[0][2:])
    masks[0] = (masks[0][0], True, *masks[0][2:])
    return replace(ctx, values=tuple(values), availability=tuple(states), mask=tuple(masks))


def test_native_forecast_adapters_preserve_channel_order_and_missingness(frames):
    np = pytest.importorskip('numpy')
    ctx = with_partial_channel(frames[0])

    class ChronosProbe:
        def predict_quantiles(self, inputs, *, prediction_length, quantile_levels):
            arr = inputs[0]['target']
            assert arr.shape == (2, 60) and np.isnan(arr[1, 1:]).all()
            assert prediction_length == 1 and quantile_levels == [0.5]
            return [np.asarray([[[2.0]], [[4.0]]])], None

    class TimesFMProbe:
        def forecast(self, *, horizon, inputs):
            assert horizon == 1 and len(inputs) == 1 and inputs[0].shape == (60,)
            return np.asarray([[7.0]]), None

    assert _chronos(ChronosProbe(), ctx) == (2.0, 4.0, *((None,) * (WIDTH - 2)))
    assert _timesfm(TimesFMProbe(), ctx) == (7.0, *((None,) * (WIDTH - 1)))


def test_toto_receives_explicit_per_channel_mask(frames):
    torch = pytest.importorskip('torch')
    ctx = with_partial_channel(frames[0])

    class TotoProbe:
        def forecast(self, inputs, *, horizon, has_missing_values):
            assert horizon == 1 and has_missing_values is True
            assert tuple(inputs['target'].shape) == (1, 2, 60)
            assert inputs['target_mask'][0, 1].sum().item() == 1
            assert inputs['series_ids'].tolist() == [[0, 1]]
            output = torch.full((9, 1, 2, 1), 99.0)
            output[4, 0, :, 0] = torch.tensor([2.0, 4.0])
            return output

    assert _toto(TotoProbe(), torch, 'cpu', ctx) == (2.0, 4.0, *((None,) * (WIDTH - 2)))
