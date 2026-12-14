import json
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path


@dataclass(frozen=True)
class ResultRow:
    provenance: dict[str, object]
    calibration: dict[str, object]
    metrics: dict[str, object]
    performance: dict[str, object]
    explanation: dict[str, object]

    def payload(self) -> dict[str, object]:
        return {
            "provenance": self.provenance,
            "calibration": self.calibration,
            "metrics": self.metrics,
            "performance": self.performance,
            "explanation": self.explanation,
        }

    def canonical_json(self) -> str:
        return json.dumps(self.payload(), sort_keys=True, separators=(",", ":"))

    @property
    def row_hash(self) -> str:
        return sha256(self.canonical_json().encode("utf-8")).hexdigest()


def write_jsonl(path: Path, rows: list[ResultRow]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(row.canonical_json() for row in rows) + "\n"
    path.write_text(content, encoding="utf-8", newline="\n")


def upsert_jsonl(path: Path, rows: list[ResultRow]) -> None:
    existing = read_jsonl(path) if path.exists() else []
    keyed = {result_key(row): row for row in existing}
    for row in rows:
        keyed[result_key(row)] = row
    write_jsonl(path, [keyed[key] for key in sorted(keyed)])


def result_key(row: ResultRow) -> str:
    provenance = row.provenance
    calibration = row.calibration
    return "|".join(
        str(value)
        for value in (
            provenance.get("model_name"),
            provenance.get("view"),
            provenance.get("horizon"),
            provenance.get("seed"),
            calibration.get("requested_fpr"),
        )
    )


def read_jsonl(path: Path) -> list[ResultRow]:
    rows: list[ResultRow] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        payload = json.loads(line)
        rows.append(
            ResultRow(
                provenance=payload["provenance"],
                calibration=payload["calibration"],
                metrics=payload["metrics"],
                performance=payload["performance"],
                explanation=payload["explanation"],
            )
        )
    return rows
