"""Local sealed-input inspection and explicitly synthetic DRAFT wiring exercise.

No production aggregation is selected by this CLI. Real formula admission remains
blocked pending the required approved feature-spec; Python API accepts reviewed
local reducers without granting final scientific acceptance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from jsonschema import ValidationError

from .assembly import FeaturePlan, FeatureReducer, assemble_draft, write_draft
from .canonical import canonical_bytes, canonical_sha256, parse_utc
from .constants import PRIMARY_TELEMETRY_SOURCES
from .sealed import (
    AssemblyError,
    IntakeBindings,
    digest,
    object_json,
    pinned_file,
    read_sealed,
    require,
)


def _synthetic_count(payloads: tuple[Mapping[str, Any], ...]) -> int:
    return len(payloads)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sealed-root", type=Path, required=True)
    parser.add_argument("--schema-dir", type=Path, required=True)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--request-sha256", required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--synthetic-diagnostic", action="store_true")
    args = parser.parse_args(argv)
    try:
        request = object_json(pinned_file(args.request, args.request_sha256))
        bindings = IntakeBindings(**request["bindings"])
        intake = read_sealed(args.sealed_root, args.schema_dir, bindings)
        if args.output is None:
            print(
                json.dumps(
                    {
                        "classification": "SEALED_LOCAL_CONSISTENCY_VERIFIED",
                        "events": len(intake.events),
                        "authenticity": "NOT_PROVEN",
                    }
                )
            )
            return 0
        require(
            args.synthetic_diagnostic
            and request["synthetic"] is True
            and intake.manifest["collector_revision"] == "SYNTHETIC",
            "APPROVED_PRODUCTION_FEATURE_SPEC_UNAVAILABLE",
        )
        # Explicitly non-scientific count probe, including resource sample counts.
        # This is NOT a proposed/frozen SYSTEM_RESOURCE feature or resampling rule.
        specification = canonical_bytes(
            {
                "synthetic": True,
                "operation": "event-count-probe",
                "sources": list(PRIMARY_TELEMETRY_SOURCES),
            }
        )
        metadata = {
            "feature_schema_version": "feature-spec-v2.0.0",
            "namespace": "SYNTHETIC_DIAGNOSTIC_ONLY",
            "semantic_version": "0.0.0",
            "lifecycle_state": "DRAFT",
            "test_independent": True,
            "specification_hash": hashlib.sha256(specification).hexdigest(),
        }
        features = FeaturePlan(
            metadata,
            specification,
            tuple(
                FeatureReducer(s, "synthetic_event_count", _synthetic_count)
                for s in PRIMARY_TELEMETRY_SOURCES
            ),
        )
        result = assemble_draft(
            intake,
            parse_utc(request["decision_time"]),
            features,
            request["split_manifest"],
            environment="SYNTHETIC_ONLY",
            capture_contract_version="SYNTHETIC_ONLY",
            applicability=request["applicability"],
            lifecycle_state=request.get("lifecycle_state", "DRAFT"),
        )
        code_pin = canonical_sha256(
            [
                {"path": p.name, "sha256": digest(p.read_bytes()), "bytes": len(p.read_bytes())}
                for p in sorted(Path(__file__).parent.glob("*.py"))
            ]
        )
        manifest = write_draft(
            args.output,
            result,
            intake,
            features,
            source_revision=code_pin,
            git_revision=request.get("git_revision", "UNRECORDED_DRAFT"),
        )
        print(
            json.dumps(
                {
                    "classification": "SYNTHETIC_DRAFT_ASSEMBLED",
                    "scientific_acceptance": "NOT_ACCEPTED",
                    "logical_fingerprint": manifest["logical_fingerprint"],
                    "manifest_sha256": digest(
                        (args.output / "manifests/dataset-manifest.json").read_bytes()
                    ),
                    "checksum_set_sha256": digest(
                        (args.output / "manifests/SHA256SUMS.txt").read_bytes()
                    ),
                }
            )
        )
        return 0
    except (ValueError, KeyError, TypeError, OSError, ValidationError):
        # Do not leak schema error instances or source values to the terminal.
        error = sys.exception()
        code = str(error) if isinstance(error, AssemblyError) else "MALFORMED_OR_UNSUPPORTED_INPUT"
        print(json.dumps({"classification": "ASSEMBLY_REJECTED", "code": code}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
