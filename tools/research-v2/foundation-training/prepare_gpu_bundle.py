"""Build a code-only Python 3.11 handoff without modifying shared Dataset v2.

Run with the existing local Python >=3.13. No install, network, model loading,
data export, scheduler command, or training occurs here. The shared package's
>=3.13 requirement remains authoritative for its full API; this is a pinned
model-side dependency snapshot, not a replacement installation of that package.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import runpy
import sys

from cpu_boundary_check import canonical_vectors


TRAINING = (
    "train_chronos.py", "experiment.py", "gpu_resources.py", "submit.sh",
    "job.sh", "collect.sh", "cpu_boundary_check.py", "prepare_gpu_bundle.py",
    "queue_boundary_check.py",
)
ADAPTER = ("adapter.py", "normal_inputs.py", "normal_fit.py")
REPLACEMENTS = {
    "canonical.py": (
        ("type CanonicalScalar = None | bool | int | str",
         "CanonicalScalar: TypeAlias = Union[None, bool, int, str]"),
        ("type CanonicalValue = CanonicalScalar | list[CanonicalValue] | dict[str, CanonicalValue]",
         'CanonicalValue: TypeAlias = Union[CanonicalScalar, list["CanonicalValue"], dict[str, "CanonicalValue"]]'),
    ),
    "assembly.py": (
        ("type Reducer = Callable[[tuple[Mapping[str, Any], ...]], float | int | None]",
         "Reducer: TypeAlias = Callable[[tuple[Mapping[str, Any], ...]], float | int | None]"),
    ),
    "feature_reducers.py": (
        ("type CoverageProvider = Callable[[ReductionSlot], ReconciledCoverage | None]",
         "CoverageProvider: TypeAlias = Callable[[ReductionSlot], ReconciledCoverage | None]"),
    ),
}


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def document(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def functions(tree: ast.Module) -> list[str]:
    # Includes every complete function/class AST, annotations, decorators, and
    # bodies. Only module-level alias syntax/imports may differ.
    return [ast.dump(node, include_attributes=False) for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]


def translate(name: str, raw: bytes) -> tuple[bytes, str | None]:
    source = raw.decode("utf-8")
    if name not in REPLACEMENTS:
        if any(isinstance(node, ast.TypeAlias) for node in ast.walk(ast.parse(source))):
            raise ValueError("UNREVIEWED_TYPE_ALIAS: " + name)
        return raw, None
    old_tree = ast.parse(source)
    aliases = [node for node in old_tree.body if isinstance(node, ast.TypeAlias)]
    if len(aliases) != len(REPLACEMENTS[name]):
        raise ValueError("TYPE_ALIAS_SET_CHANGED: " + name)
    for before, after in REPLACEMENTS[name]:
        if source.count(before) != 1:
            raise ValueError("TYPE_ALIAS_SOURCE_CHANGED: " + name)
        source = source.replace(before, after, 1)
    if name == "canonical.py":
        source = "from __future__ import annotations\nfrom typing import TypeAlias, Union\n" + source
    else:
        source = source.replace("from typing import Any\n", "from typing import Any, TypeAlias\n", 1)
    new_tree = ast.parse(source, feature_version=(3, 11))
    if functions(old_tree) != functions(new_tree):
        raise ValueError("FUNCTION_OR_CLASS_AST_CHANGED: " + name)
    return source.encode("utf-8"), sha(document(functions(old_tree)))


def dependency_closure(package: Path) -> list[Path]:
    pending = {"__init__", "access", "feature_reducers", "reduction", "telemetry",
               "time_contract", "journal_segments", "sealed", "splits"}
    seen: set[str] = set()
    while pending:
        name = min(pending)
        pending.remove(name)
        if name in seen:
            continue
        path = package / (name + ".py")
        tree = ast.parse(path.read_bytes())
        seen.add(name)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level:
                if node.level != 1 or not node.module or "." in node.module:
                    raise ValueError("UNREVIEWED_RELATIVE_IMPORT")
                pending.add(node.module)
    return [package / (name + ".py") for name in sorted(seen)]


def build(repo: Path, output: Path) -> dict:
    if sys.version_info < (3, 13):
        raise ValueError("BUILD_REQUIRES_EXISTING_LOCAL_PYTHON_313")
    repo = repo.resolve(strict=True)
    output = output.absolute()
    allowed = repo / ".tmp-dv2-gpu-key-auth-prep-20261119"
    if not output.is_relative_to(allowed) or output == allowed:
        raise ValueError("OUTPUT_MUST_BE_UNIQUE_CHILD_OF_AUTH_PREP_DIRECTORY")
    training = repo / "tools/research-v2/foundation-training"
    adapter = repo / "tools/research-v2/chronos-v2-adapter"
    dataset = repo / "tools/research-v2/dataset-v2"
    inputs = [(training / name, "foundation-training/" + name) for name in TRAINING]
    inputs += [(adapter / name, "chronos-v2-adapter/" + name) for name in ADAPTER]
    inputs += [(path, "dataset-v2/src/sentinel_dataset_v2/" + path.name)
               for path in dependency_closure(dataset / "src/sentinel_dataset_v2")]
    # Public schema/specification source only; no captured data or credentials.
    inputs += [(path, "dataset-v2/" + path.relative_to(dataset).as_posix())
               for folder in ("schemas", "config")
               for path in sorted((dataset / folder).iterdir()) if path.is_file()]
    output.mkdir(parents=True, exist_ok=False)
    records = []
    originals: dict[Path, bytes] = {}
    for path, relative in inputs:
        if path.is_symlink() or path.stat().st_nlink != 1:
            raise ValueError("SOURCE_MUST_BE_REGULAR_SINGLE_LINK: " + relative)
        raw = originals[path] = path.read_bytes()
        translated, ast_pin = translate(path.name, raw) if relative.startswith("dataset-v2/src/") else (raw, None)
        if relative.endswith(".py"):
            ast.parse(translated, filename=relative, feature_version=(3, 11))
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(translated)
        records.append({"source": path.relative_to(repo).as_posix(), "bundle": relative,
                        "source_sha256": sha(raw), "bundle_sha256": sha(translated),
                        "function_class_ast_sha256": ast_pin})
    original = runpy.run_path(str(dataset / "src/sentinel_dataset_v2/canonical.py"))
    copied = runpy.run_path(str(output / "dataset-v2/src/sentinel_dataset_v2/canonical.py"))
    expected = canonical_vectors(original)
    if canonical_vectors(copied) != expected:
        raise ValueError("CANONICAL_BEHAVIOR_CHANGED")
    proof = {
        "version": "chronos-v2-model-side-python311-snapshot-v1",
        "scope": "CODE_ONLY_CPU_CHECKED_NO_COHORT_NO_TRAINING_NO_SUBMISSION",
        "shared_package_requires_python": ">=3.13",
        "translation": "four PEP695 declarations to typing.TypeAlias; canonical annotations postponed",
        "alias_introspection": "TypeAliasType identity is intentionally not preserved; no consumer uses it",
        "canonical_vectors": expected, "canonical_vectors_sha256": sha(document(expected)),
        "files": records,
    }
    for path, raw in originals.items():
        if path.read_bytes() != raw:
            raise ValueError("SOURCE_CHANGED_DURING_BUILD: " + str(path))
    (output / "COMPATIBILITY.json").write_bytes(document(proof))
    listing = "".join(sha(path.read_bytes()) + "  " + path.relative_to(output).as_posix() + "\n"
                      for path in sorted(output.rglob("*")) if path.is_file())
    (output / "SHA256SUMS.txt").write_bytes(listing.encode())
    return {"bundle": str(output), "files": len(records) + 1,
            "inventory_sha256": sha(listing.encode()),
            "compatibility_sha256": sha(document(proof)),
            "translated_modules": sorted(REPLACEMENTS), "canonical_vectors": len(expected)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.repo, args.output), sort_keys=True))
