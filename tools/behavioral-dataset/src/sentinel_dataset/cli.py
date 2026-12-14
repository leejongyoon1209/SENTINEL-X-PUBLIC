import argparse
import json
from pathlib import Path

from .benchmark_builder import build_benchmark
from .benchmark_config import load_benchmark_config
from .builder import build


def _mark_failed_benchmark(output: Path, config_path: Path) -> None:
    dataset_name = load_benchmark_config(config_path).simulation.dataset_name
    for temporary in output.glob(f".{dataset_name}-*.generating"):
        manifest_path = temporary / "manifest.json"
        if not manifest_path.exists():
            continue
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("status") != "FROZEN":
            manifest["status"] = "FAILED"
            manifest_path.write_text(
                json.dumps(manifest, sort_keys=True, separators=(",", ":")),
                encoding="utf-8",
                newline="\n",
            )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    parser.add_argument("--benchmark-v1", action="store_true")
    arguments = parser.parse_args()
    builder = build_benchmark if arguments.benchmark_v1 else build
    try:
        print(builder(arguments.config, arguments.output, arguments.repository))
    except Exception:
        if arguments.benchmark_v1:
            _mark_failed_benchmark(arguments.output, arguments.config)
        raise


if __name__ == "__main__":
    main()
