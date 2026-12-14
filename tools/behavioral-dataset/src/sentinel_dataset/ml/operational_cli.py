import argparse
import json
from pathlib import Path

from .config import load_experiment_config
from .operational import load_protocol, run_operational_evaluation, write_operational_report


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Task 8.3 offline operational evaluation")
    result.add_argument("--repository", type=Path, required=True)
    result.add_argument("--dataset", type=Path, required=True)
    result.add_argument("--task-8-2-config", type=Path, required=True)
    result.add_argument("--protocol", type=Path, required=True)
    result.add_argument("--artifacts", type=Path, required=True)
    result.add_argument("--registry", type=Path, required=True)
    result.add_argument("--json-output", type=Path, required=True)
    result.add_argument("--markdown-output", type=Path, required=True)
    return result


def main() -> None:
    arguments = parser().parse_args()
    report = run_operational_evaluation(
        repository=arguments.repository,
        dataset_root=arguments.dataset,
        task82_config=load_experiment_config(arguments.task_8_2_config),
        protocol=load_protocol(arguments.protocol),
        artifacts=arguments.artifacts,
        registry_path=arguments.registry,
    )
    write_operational_report(report, arguments.json_output, arguments.markdown_output)
    print(
        json.dumps(
            {
                "json_output": str(arguments.json_output),
                "markdown_output": str(arguments.markdown_output),
                "scientific_payload_sha256": report["scientific_payload_sha256"],
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
