"""Fail-safe candidate staging and immutable destination promotion."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Self


class ImmutableBuild:
    def __init__(self, destination: Path) -> None:
        self.destination = destination.resolve()
        if self.destination.exists():
            raise FileExistsError(f"immutable destination already exists: {self.destination}")
        self.staging = Path(
            tempfile.mkdtemp(
                prefix=f".{self.destination.name}.staging-", dir=self.destination.parent
            )
        )
        self._promoted = False

    def promote(self) -> Path:
        if self.destination.exists():
            raise FileExistsError(f"immutable destination already exists: {self.destination}")
        os.replace(self.staging, self.destination)
        self._promoted = True
        return self.destination

    def reject(self, audit_evidence: bytes) -> Path:
        audit_dir = self.staging / "audit"
        audit_dir.mkdir(parents=True, exist_ok=True)
        (audit_dir / "rejection-evidence.json").write_bytes(audit_evidence)
        rejected = self.destination.with_name(f"{self.destination.name}.rejected")
        if rejected.exists():
            raise FileExistsError(f"rejected destination already exists: {rejected}")
        os.replace(self.staging, rejected)
        self._promoted = True
        return rejected

    def close(self) -> None:
        if not self._promoted and self.staging.exists():
            shutil.rmtree(self.staging)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
