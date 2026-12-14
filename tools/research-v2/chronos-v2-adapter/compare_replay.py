"""Evaluator-only comparison on exactly matched contexts, targets and valid cells."""

from argparse import ArgumentParser
from collections import defaultdict
from datetime import UTC, datetime
import math
from pathlib import Path

from adapter import FEATURES, require
from research_replay import MODE, Forecast, ScoringTarget, _read, _target, _write_new, score
from sentinel_dataset_v2.sealed import safe_file


def compare(records: tuple[tuple[Forecast, ScoringTarget], ...], *, as_of: datetime) -> dict:
    # Reuse the pinned forecast/target binding and scorer time rules.
    score(records, as_of=as_of)
    samples = {}
    arms = set()
    for forecast, target in records:
        arm = (forecast.model, forecast.model_sha256)
        arms.add(arm)
        key = (target.origin, target.context_sha256, target.decision)
        matched, by_arm = samples.setdefault(key, (target, {}))
        require(matched == target, 'REPLAY_PAIRED_TARGET_CHANGED')
        by_arm[arm] = forecast
    require(len(arms) >= 2, 'REPLAY_PAIRED_TWO_ARMS')
    counts = defaultdict(int)
    errors = defaultdict(list)
    for target, by_arm in samples.values():
        require(set(by_arm) == arms, 'REPLAY_PAIRED_CONTEXT_SET')
        for i, feature in enumerate(FEATURES):
            key = (target.origin, target.cohort, feature)
            counts[key] += 1
            value = target.frame.values[0][i]
            if value is None or any(item.point[i] is None for item in by_arm.values()):
                continue
            for arm, forecast in by_arm.items():
                errors[(key, arm)].append(abs(value - forecast.point[i]))
    return {'mode': MODE, 'formal_eligible': False, 'matched_contexts': len(samples), 'groups': [
        {'model': arm[0], 'model_sha256': arm[1], 'origin': key[0], 'cohort': key[1],
         'source': key[2].split('.', 1)[0], 'feature': key[2], 'opportunities': n,
         'paired_scored': len(vals), 'paired_mae': math.fsum(v / len(vals) for v in vals) if vals else None}
        for key, n in sorted(counts.items())
        for arm in sorted(arms)
        for vals in (errors[(key, arm)],)
    ]}


def main():
    cli = ArgumentParser(description=__doc__)
    cli.add_argument('--manifest', type=Path, required=True)
    cli.add_argument('--manifest-sha256', required=True)
    cli.add_argument('--output', type=Path, required=True)
    args = cli.parse_args()
    manifest = _read(args.manifest, args.manifest_sha256)
    require(set(manifest) == {'schema', 'records'} and manifest['schema'] == 'sx-replay-comparison-v1'
            and type(manifest['records']) is list and 2 <= len(manifest['records']) <= 8192,
            'REPLAY_PAIRED_MANIFEST')
    root = args.manifest.parent
    records = []
    for item in manifest['records']:
        require(type(item) is dict and set(item) == {'forecast', 'forecast_sha256', 'target', 'target_sha256'},
                'REPLAY_PAIRED_ENTRY')
        forecast = _read(safe_file(root, item['forecast']), item['forecast_sha256'])
        forecast['point'] = tuple(forecast['point'])
        target = _target(_read(safe_file(root, item['target']), item['target_sha256']))
        records.append((Forecast(**forecast), target))
    print(_write_new(args.output, compare(tuple(records), as_of=datetime.now(UTC))))


if __name__ == '__main__':
    main()
