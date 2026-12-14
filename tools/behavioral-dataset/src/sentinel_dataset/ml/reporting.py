import json
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from statistics import fmean, pstdev
from typing import Any, cast

from .config import ExperimentConfig, ModelName, View
from .data import FrozenDataset, SequenceDataset
from .evaluation import TEST_SPLITS, indexes_for
from .registry import ResultRow, read_jsonl

SEQUENCE_METRICS = (
    "precision",
    "recall",
    "f1",
    "fpr",
    "auprc",
    "auroc",
    "false_alerts_per_1000_sequences",
)
EPISODE_METRICS = (
    "episode_detection_rate",
    "missed_episode_rate",
    "mean_detection_delay_seconds",
    "median_detection_delay_seconds",
)


def build_report(
    *,
    dataset: FrozenDataset,
    config: ExperimentConfig,
    selection_path: Path,
    registry_path: Path,
) -> dict[str, object]:
    provenance = dataset.verify()
    selection = json.loads(selection_path.read_text(encoding="utf-8"))
    rows = read_jsonl(registry_path)
    selected = _selected_rows(rows, config, selection)
    expected = len(ModelName) * 3 * len(config.final_seeds) * len(config.operating_fprs)
    if len(selected) != expected:
        raise ValueError(f"expected {expected} selected result rows, found {len(selected)}")
    grouped: dict[tuple[str, str, float], list[ResultRow]] = defaultdict(list)
    for row in selected:
        grouped[
            (
                str(row.provenance["model_name"]),
                str(row.provenance["view"]),
                float(str(row.calibration["requested_fpr"])),
            )
        ].append(row)
    dataset_cache: dict[tuple[View, int], SequenceDataset] = {}
    scorecard = []
    for key, group in sorted(grouped.items()):
        model_name, view_name, requested_fpr = key
        if sorted(int(str(row.provenance["seed"])) for row in group) != sorted(
            config.final_seeds
        ):
            raise ValueError(f"incomplete seed matrix for {key}")
        metric_view, horizon = _metric_view_and_horizon(group[0])
        dataset_key = (metric_view, horizon)
        if dataset_key not in dataset_cache:
            dataset_cache[dataset_key] = dataset.load(metric_view, horizon)
        sequence_dataset = dataset_cache[dataset_key]
        scorecard.append(
            {
                "model": model_name,
                "view": view_name,
                "source_horizon": _optional_int(group[0].provenance.get("source_horizon")),
                "tenant_horizon": _optional_int(group[0].provenance.get("tenant_horizon")),
                "horizon": _optional_int(group[0].provenance.get("horizon")),
                "requested_validation_fpr": requested_fpr,
                "seeds": sorted(int(str(row.provenance["seed"])) for row in group),
                "calibration": _aggregate(
                    group,
                    (
                        "calibration",
                        "decision_threshold" if view_name == "source_tenant_or" else "threshold",
                    ),
                ),
                "sequence": _aggregate_sequence(group, sequence_dataset),
                "episode": _aggregate_episode(group),
                "performance": {
                    "inference_latency_ms_per_sequence": _aggregate(
                        group, ("performance", "inference_latency_ms_per_sequence")
                    ),
                    "model_artifact_size_bytes": _aggregate(
                        group, ("performance", "model_artifact_size_bytes")
                    ),
                },
                "explainability": _aggregate_explanations(group),
            }
        )
    registry_hash = sha256(registry_path.read_bytes()).hexdigest()
    return {
        "task": "8.2",
        "dataset": {
            "version": provenance.version,
            "fingerprint": provenance.fingerprint,
            "split_manifest_hash": provenance.split_manifest_hash,
            "generation_git_sha": provenance.generation_git_sha,
            "status": provenance.status,
            "quality_status": provenance.quality_status,
        },
        "experiment": {
            "configuration_hash": config.configuration_hash,
            "experiment_git_sha": sorted(
                {str(row.provenance["experiment_git_sha"]) for row in selected}
            ),
            "registry_sha256": registry_hash,
            "registry_rows": len(rows),
            "selected_rows": len(selected),
            "selection": selection,
            "threshold_policy": "benign validation empirical higher quantile only",
            "test_labels_used_for_training_or_calibration": False,
        },
        "selected_result_provenance": [
            {
                "provenance": row.provenance,
                "calibration": row.calibration,
            }
            for row in sorted(selected, key=lambda item: item.canonical_json())
        ],
        "scorecard": scorecard,
        "horizon_ablation": _horizon_ablation(rows, config),
    }


def write_report(report: dict[str, object], json_path: Path, markdown_path: Path) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(
        render_scorecard_markdown(report), encoding="utf-8", newline="\n"
    )


def render_scorecard_markdown(report: dict[str, object]) -> str:
    lines = [
        "# Task 8.2 generated scorecard",
        "",
        "> Generated from the machine-readable experiment registry by",
        "> `python -m sentinel_dataset.ml.cli report`; do not edit by hand.",
        "",
        "Values are five-seed population mean ± standard deviation.",
        "",
        "| Model | View | Val FPR | Known recall | Evasion recall | AUPRC | Benign FPR | Hard-negative FPR | Known episode | Evasion episode | Latency ms/seq |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in cast(list[dict[str, Any]], report["scorecard"]):
        sequence = cast(dict[str, Any], row["sequence"])
        episode = cast(dict[str, Any], row["episode"])
        performance = cast(dict[str, Any], row["performance"])
        lines.append(
            "| {model} | {view} | {fpr:.1%} | {known} | {evasion} | {auprc} | "
            "{benign} | {hard_negative} | {known_episode} | {evasion_episode} | {latency} |".format(
                model=row["model"],
                view=row["view"],
                fpr=float(str(row["requested_validation_fpr"])),
                known=_format_stat(
                    dict(sequence["TEST_D_KNOWN_CREDENTIAL_STUFFING"])["recall"]
                ),
                evasion=_format_stat(
                    dict(sequence["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"])["recall"]
                ),
                auprc=_format_stat(dict(sequence["OVERALL"])["auprc"]),
                benign=_format_stat(dict(sequence["OVERALL"])["fpr"]),
                hard_negative=_format_stat(
                    dict(sequence["TEST_C_HARD_NEGATIVE_BENIGN"])["fpr"]
                ),
                known_episode=_format_stat(
                    dict(episode["TEST_D_KNOWN_CREDENTIAL_STUFFING"])[
                        "episode_detection_rate"
                    ]
                ),
                evasion_episode=_format_stat(
                    dict(episode["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"])[
                        "episode_detection_rate"
                    ]
                ),
                latency=_format_stat(performance["inference_latency_ms_per_sequence"]),
            )
        )
    lines.extend(
        [
            "",
            "`Benign FPR` is calculated across TEST-A/B/C. Pure-class TEST rows retain null",
            "AUPRC/AUROC where those metrics are undefined.",
            "",
        ]
    )
    return "\n".join(lines)


def _selected_rows(
    rows: list[ResultRow], config: ExperimentConfig, selection: dict[str, Any]
) -> list[ResultRow]:
    selected: list[ResultRow] = []
    for row in rows:
        model = str(row.provenance.get("model_name"))
        view = str(row.provenance.get("view"))
        seed = int(str(row.provenance.get("seed", -1)))
        if model not in selection["models"] or seed not in config.final_seeds:
            continue
        if view == "source_tenant_or":
            selected.append(row)
            continue
        if view in {View.SOURCE.value, View.TENANT.value}:
            expected_horizon = int(selection["models"][model][f"{view}_horizon"])
            if int(str(row.provenance.get("horizon", -1))) == expected_horizon:
                selected.append(row)
    return selected


def _metric_view_and_horizon(row: ResultRow) -> tuple[View, int]:
    if row.provenance["view"] == "source_tenant_or":
        return View.TENANT, int(str(row.provenance["tenant_horizon"]))
    return View(str(row.provenance["view"])), int(str(row.provenance["horizon"]))


def _aggregate_sequence(
    rows: list[ResultRow], dataset: SequenceDataset
) -> dict[str, object]:
    names = [*TEST_SPLITS, "KNOWN_VS_ALL_BENIGN", "EVASION_VS_ALL_BENIGN", "OVERALL"]
    result: dict[str, object] = {}
    tenant_days = _tenant_day_denominators(dataset)
    for name in names:
        values: dict[str, object] = {
            metric: _aggregate(rows, ("metrics", "sequence", name, metric))
            for metric in SEQUENCE_METRICS
        }
        if name in tenant_days:
            false_alerts = [
                float(_dig(row, ("metrics", "sequence", name, "alerts"))) for row in rows
            ]
            values["false_alerts_per_tenant_day"] = _stats(
                [value / tenant_days[name] for value in false_alerts]
            )
            values["benign_tenant_days"] = tenant_days[name]
        elif name == "OVERALL":
            alerts = [
                sum(
                    float(_dig(row, ("metrics", "sequence", test_name, "alerts")))
                    for test_name in TEST_SPLITS
                    if "BENIGN" in test_name
                )
                for row in rows
            ]
            denominator = sum(tenant_days.values())
            values["false_alerts_per_tenant_day"] = _stats(
                [value / denominator for value in alerts]
            )
            values["benign_tenant_days"] = denominator
        result[name] = values
    return result


def _aggregate_episode(rows: list[ResultRow]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name in (
        "TEST_D_KNOWN_CREDENTIAL_STUFFING",
        "TEST_E_RULE_EVASION_CREDENTIAL_STUFFING",
    ):
        result[name] = {
            metric: _aggregate(rows, ("metrics", "episode", name, metric))
            for metric in EPISODE_METRICS
        }
    return result


def _tenant_day_denominators(dataset: SequenceDataset) -> dict[str, int]:
    result: dict[str, int] = {}
    for name, splits in TEST_SPLITS.items():
        if "BENIGN" not in name:
            continue
        indexes = indexes_for(dataset, splits)
        days = dataset.window_ends[indexes].astype("datetime64[D]").astype(str)
        result[name] = len(
            set(zip(dataset.tenant_ids[indexes].tolist(), days.tolist(), strict=True))
        )
    return result


def _aggregate_explanations(rows: list[ResultRow]) -> dict[str, object]:
    kinds = sorted({str(row.explanation.get("kind")) for row in rows})
    features: Counter[str] = Counter()
    for row in rows:
        for item in cast(list[dict[str, object]], row.explanation.get("top_features", [])):
            features[str(item["feature"])] += 1
    return {
        "kinds": kinds,
        "attention_is_explanation": False,
        "top_feature_frequency": [
            {"feature": feature, "seed_operating_point_mentions": count}
            for feature, count in features.most_common()
        ],
    }


def _horizon_ablation(
    rows: list[ResultRow], config: ExperimentConfig
) -> list[dict[str, object]]:
    selected = [
        row
        for row in rows
        if row.provenance.get("view") in {View.SOURCE.value, View.TENANT.value}
        and row.provenance.get("seed") == config.ablation_seed
        and float(str(row.calibration["requested_fpr"])) == 0.01
    ]
    return [
        {
            "model": row.provenance["model_name"],
            "view": row.provenance["view"],
            "horizon": row.provenance["horizon"],
            "final_validation_loss": (
                cast(list[float], row.performance["validation_losses"])[-1]
                if row.performance.get("validation_losses")
                else None
            ),
            "known_recall": _dig(
                row,
                (
                    "metrics",
                    "sequence",
                    "TEST_D_KNOWN_CREDENTIAL_STUFFING",
                    "recall",
                ),
            ),
            "evasion_recall": _dig(
                row,
                (
                    "metrics",
                    "sequence",
                    "TEST_E_RULE_EVASION_CREDENTIAL_STUFFING",
                    "recall",
                ),
            ),
            "hard_negative_fpr": _dig(
                row,
                ("metrics", "sequence", "TEST_C_HARD_NEGATIVE_BENIGN", "fpr"),
            ),
            "overall_auprc": _dig(row, ("metrics", "sequence", "OVERALL", "auprc")),
        }
        for row in sorted(
            selected,
            key=lambda item: (
                str(item.provenance["model_name"]),
                str(item.provenance["view"]),
                int(str(item.provenance["horizon"])),
            ),
        )
    ]


def _aggregate(rows: list[ResultRow], path: tuple[str, ...]) -> dict[str, float | int | None]:
    values = [_dig(row, path) for row in rows]
    return _stats([float(str(value)) for value in values if value is not None])


def _dig(row: ResultRow, path: tuple[str, ...]) -> Any:
    value: Any = row.payload()
    for part in path:
        value = value[part]
    return value


def _stats(values: list[float]) -> dict[str, float | int | None]:
    if not values:
        return {"mean": None, "std": None, "n": 0}
    return {"mean": fmean(values), "std": pstdev(values), "n": len(values)}


def _optional_int(value: object) -> int | None:
    return int(str(value)) if value is not None else None


def _format_stat(value: object) -> str:
    stats = cast(dict[str, object], value)
    mean = stats["mean"]
    standard_deviation = stats["std"]
    if mean is None:
        return "n/a"
    return f"{float(str(mean)):.4f} ± {float(str(standard_deviation)):.4f}"
