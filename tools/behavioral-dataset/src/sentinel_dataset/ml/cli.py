import argparse
import json
from pathlib import Path
from typing import cast

from .combination import combine_source_tenant_results
from .config import ModelName, View, load_experiment_config
from .data import FrozenDataset
from .reporting import build_report, write_report
from .runner import run_experiment


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Task 8.2 behavioral anomaly experiments")
    subcommands = result.add_subparsers(dest="command", required=True)
    verify = subcommands.add_parser("verify-dataset")
    _common(verify)
    run = subcommands.add_parser("run")
    _common(run)
    run.add_argument("--repository", type=Path, required=True)
    run.add_argument("--model", type=ModelName, choices=list(ModelName), required=True)
    run.add_argument("--view", type=View, choices=list(View), required=True)
    run.add_argument("--horizon", type=int, choices=[6, 12, 24], required=True)
    run.add_argument("--seed", type=int, required=True)
    run.add_argument("--artifacts", type=Path, required=True)
    run.add_argument("--registry", type=Path, required=True)
    run.add_argument("--device", choices=["cpu", "cuda"])
    combine = subcommands.add_parser("combine")
    _common(combine)
    combine.add_argument("--selection", type=Path, required=True)
    combine.add_argument("--artifacts", type=Path, required=True)
    combine.add_argument("--registry", type=Path, required=True)
    report = subcommands.add_parser("report")
    _common(report)
    report.add_argument("--selection", type=Path, required=True)
    report.add_argument("--registry", type=Path, required=True)
    report.add_argument("--json-output", type=Path, required=True)
    report.add_argument("--markdown-output", type=Path, required=True)
    return result


def _common(command: argparse.ArgumentParser) -> None:
    command.add_argument("--config", type=Path, required=True)
    command.add_argument("--dataset", type=Path, required=True)


def main() -> None:
    arguments = parser().parse_args()
    config = load_experiment_config(arguments.config)
    if arguments.command == "verify-dataset":
        provenance = FrozenDataset(arguments.dataset, config).verify()
        print(json.dumps(provenance.__dict__, sort_keys=True))
        return
    if arguments.command == "combine":
        combined = combine_source_tenant_results(
            dataset_root=arguments.dataset,
            config=config,
            selection_path=arguments.selection,
            artifacts=arguments.artifacts,
            registry=arguments.registry,
        )
        print(json.dumps({"combined_result_rows": len(combined)}, sort_keys=True))
        return
    if arguments.command == "report":
        report = build_report(
            dataset=FrozenDataset(arguments.dataset, config),
            config=config,
            selection_path=arguments.selection,
            registry_path=arguments.registry,
        )
        write_report(report, arguments.json_output, arguments.markdown_output)
        print(
            json.dumps(
                {
                    "json_output": str(arguments.json_output),
                    "markdown_output": str(arguments.markdown_output),
                    "scorecard_rows": len(cast(list[object], report["scorecard"])),
                },
                sort_keys=True,
            )
        )
        return
    rows = run_experiment(
        repository=arguments.repository,
        dataset_root=arguments.dataset,
        config=config,
        model_name=arguments.model,
        view=arguments.view,
        horizon=arguments.horizon,
        seed=arguments.seed,
        artifacts=arguments.artifacts,
        registry=arguments.registry,
        device=arguments.device,
    )
    print(
        json.dumps(
            {
                "result_rows": len(rows),
                "model": arguments.model.value,
                "view": arguments.view.value,
                "horizon": arguments.horizon,
                "seed": arguments.seed,
                "registry": str(arguments.registry),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
