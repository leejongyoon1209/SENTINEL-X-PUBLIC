"""Context-only forecast and separately bound scoring for public/offline research."""

from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from hashlib import sha256
import json
import math
from pathlib import Path
import re
from typing import Callable

from adapter import (ContextFrame, FEATURES, TargetFrame,
                     read_context_only, require, require_numeric_context, validate_target)
from sentinel_dataset_v2.canonical import format_utc, parse_utc
from sentinel_dataset_v2.constants import PRIMARY_ATTACK_CONDITIONS
from sentinel_dataset_v2.journal_segments import no_links
from sentinel_dataset_v2.time_contract import OpportunityTimes


MODE = 'OFFLINE_REPLAY_ONLY'
ORIGINS = ('PUBLIC_SYNTHETIC', 'V1_REFERENCE')
MODELS = ('persistence', 'chronos2', 'moment', 'toto2', 'timesfm25')
COHORTS = ('BENIGN', 'HARD_NEGATIVE', *PRIMARY_ATTACK_CONDITIONS)
MAX_DOC = 1024 * 1024
Predictor = Callable[[ContextFrame], tuple[float | None, ...]]


@dataclass(frozen=True)
class Forecast:
    mode: str
    origin: str
    model: str
    model_sha256: str
    context_sha256: str
    decision: str
    created_at: str
    point: tuple[float | None, ...]


@dataclass(frozen=True)
class ScoringTarget:
    origin: str
    context_sha256: str
    decision: str
    cohort: str
    frame: TargetFrame


def _pin(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _points(values):
    require(type(values) is tuple and len(values) == len(FEATURES)
            and all(v is None or (type(v) in (int, float) and math.isfinite(v)) for v in values),
            'REPLAY_FORECAST_SHAPE')
    return values


def persistence(frame: ContextFrame) -> tuple[float | None, ...]:
    return tuple(next((float(row[col]) for row in reversed(frame.values) if row[col] is not None), None)
                 for col in range(len(FEATURES)))


def run_forecast(frame: ContextFrame, prediction: Predictor, *, origin: str, model: str,
                 model_sha256: str, context_sha256: str, decision: datetime) -> Forecast:
    require_numeric_context(frame)
    require(origin in ORIGINS and model in MODELS and _pin(model_sha256) and _pin(context_sha256),
            'REPLAY_FORECAST_BINDING')
    times = OpportunityTimes.from_decision_time(decision)
    # The model receives no target, labels, identity, cohort, or cutoff receipt.
    point = _points(prediction(frame))
    require(all(v is None or any(row[col] for row in frame.mask) for col, v in enumerate(point)),
            'REPLAY_PREDICTION_WITHOUT_CONTEXT')
    return Forecast(MODE, origin, model, model_sha256, context_sha256, format_utc(times.decision_time),
                    format_utc(datetime.now(UTC)), point)


def score(records: tuple[tuple[Forecast, ScoringTarget], ...], *, as_of: datetime) -> dict:
    """Per-cohort, per-source error counts; no mixed-unit average or threshold fit."""
    require(bool(records), 'REPLAY_EMPTY_SCORING_BATCH')
    buckets = defaultdict(list)
    seen = set()
    availability = defaultdict(Counter)
    for forecast, target in records:
        require(forecast.mode == MODE and forecast.origin == target.origin and target.origin in ORIGINS
                and forecast.model in MODELS and _pin(forecast.model_sha256)
                and forecast.context_sha256 == target.context_sha256 and _pin(target.context_sha256)
                and forecast.decision == target.decision and target.cohort in COHORTS, 'REPLAY_SCORING_BINDING')
        times = OpportunityTimes.from_decision_time(parse_utc(target.decision))
        require(parse_utc(forecast.created_at) <= as_of and times.score_available_time <= as_of,
                'REPLAY_SCORE_BEFORE_CUTOFF')
        identity = (forecast.model, forecast.model_sha256, target.origin, target.context_sha256, target.decision)
        require(identity not in seen, 'REPLAY_DUPLICATE_SCORE')
        seen.add(identity)
        validate_target(target.frame)
        predictions = _points(forecast.point)
        for i, name in enumerate(FEATURES):
            key = (forecast.model, forecast.model_sha256, target.origin, target.cohort, name)
            value, prediction = target.frame.values[0][i], predictions[i]
            availability[key][target.frame.availability[0][i]] += 1
            if value is not None and prediction is not None:
                error = abs(value - prediction)
                require(math.isfinite(error), 'REPLAY_ERROR_OVERFLOW')
                buckets[key].append(error)
    return {'mode': MODE, 'formal_eligible': False, 'groups': [
        {'model': model, 'model_sha256': pin, 'origin': origin, 'cohort': cohort,
         'source': feature.split('.', 1)[0], 'feature': feature, 'available': dict(counts),
         'opportunities': counts.total(), 'scored': len(buckets[key]),
         'mae': (math.fsum(e / len(buckets[key]) for e in buckets[key]) if buckets[key] else None)}
        for key, counts in sorted(availability.items())
        for model, pin, origin, cohort, feature in (key,)
    ]}


def _read(path: Path, expected_sha256: str) -> dict:
    no_links(path)
    with path.open('rb') as stream:
        raw = stream.read(MAX_DOC + 1)
    require(len(raw) <= MAX_DOC and sha256(raw).hexdigest() == expected_sha256, 'REPLAY_DOCUMENT_PIN')
    doc = json.loads(raw)
    require(type(doc) is dict, 'REPLAY_DOCUMENT_SCHEMA')
    return doc


def _target(doc: dict) -> ScoringTarget:
    require(set(doc) == {'origin', 'context_sha256', 'decision', 'cohort', 'values', 'availability', 'mask'},
            'REPLAY_TARGET_SCHEMA')
    frame = TargetFrame(*(tuple(tuple(row) for row in doc[key]) for key in ('values', 'availability', 'mask')))
    return ScoringTarget(doc['origin'], doc['context_sha256'], doc['decision'], doc['cohort'], frame)


def _write_new(path: Path, doc: dict) -> str:
    raw = (json.dumps(doc, sort_keys=True, allow_nan=False) + '\n').encode('utf-8')
    with path.open('xb') as out:
        out.write(raw)
    return sha256(raw).hexdigest()


def main():
    parser = ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='command', required=True)
    forecast = modes.add_parser('forecast')
    forecast.add_argument('--dataset-root', required=True, type=Path)
    forecast.add_argument('--context', required=True)
    forecast.add_argument('--context-sha256', required=True)
    forecast.add_argument('--origin', required=True, choices=ORIGINS)
    forecast.add_argument('--decision', required=True, type=parse_utc)
    forecast.add_argument('--output', required=True, type=Path)
    forecast.add_argument('--model', default='persistence', choices=MODELS)
    forecast.add_argument('--checkpoint', type=Path)
    forecast.add_argument('--checkpoint-set-sha256')
    forecast.add_argument('--device', default='cpu', choices=('cpu', 'cuda'))
    scorer = modes.add_parser('score')
    for name in ('forecast', 'target', 'output'):
        scorer.add_argument('--'+name, required=True, type=Path)
    for name in ('forecast', 'target'):
        scorer.add_argument('--'+name+'-sha256', required=True)
    opt = parser.parse_args()
    if opt.command == 'forecast':
        frame = read_context_only(opt.dataset_root, opt.context, expected_sha256=opt.context_sha256)
        if opt.model == 'persistence':
            require(opt.checkpoint is None and opt.checkpoint_set_sha256 is None, 'REPLAY_BASELINE_NO_CHECKPOINT')
            predict = persistence
            model_pin = sha256(Path(__file__).read_bytes()).hexdigest()
        else:
            from research_models import load_predictor
            require(opt.checkpoint is not None and _pin(opt.checkpoint_set_sha256), 'REPLAY_CHECKPOINT_REQUIRED')
            predict = load_predictor(opt.model, opt.checkpoint, opt.checkpoint_set_sha256, opt.device)
            model_pin = opt.checkpoint_set_sha256
        receipt = run_forecast(frame, predict, origin=opt.origin, model=opt.model,
                               model_sha256=model_pin, context_sha256=opt.context_sha256,
                               decision=opt.decision)
        print(_write_new(opt.output, asdict(receipt)))
    else:
        doc = _read(opt.forecast, opt.forecast_sha256)
        doc['point'] = tuple(doc['point'])
        target = _target(_read(opt.target, opt.target_sha256))
        result = score(((Forecast(**doc), target),), as_of=datetime.now(UTC))
        print(_write_new(opt.output, result))


if __name__ == '__main__':
    main()
