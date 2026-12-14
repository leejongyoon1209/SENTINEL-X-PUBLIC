# Task 4 dependency audit

## Changes

Task 4 adds no production dependency. Detection Service adds two dev-only
requirements:

- `pyyaml>=6.0.3,<7` to replay the checked-in Task 2 YAML scenarios directly;
- `testcontainers[kafka]>=4.10,<5` for a real Kafka vertical integration test.

The production Docker build installs only `[project].dependencies`. PyYAML is
already present transitively through `uvicorn[standard]`; Testcontainers and
its Docker client are not installed as Task 4 production requirements.

## Initial audit

Command executed against the Detection Service development environment:

```text
python -m uv tool run pip-audit --path .venv\Lib\site-packages --progress-spinner off
```

Result: one known vulnerability was reported:

| Package | Version | Advisory | Fixed version | Scope | Task 4 path |
|---|---:|---|---:|---|---|
| pytest | 8.4.2 | PYSEC-2026-1845 | 9.0.3 | direct development dependency | test runner only |

No production runtime package finding was reported. No finding was reported
for PyYAML or Testcontainers.

## Task 4.1 resolution

The finding is resolved. Both Python services now use the same test toolchain:

- `pytest>=9.0.3,<10`, locked at `9.1.1`;
- `pytest-asyncio>=1.3,<2`, locked at `1.4.0`.

The upgrade required changing pytest-asyncio as well as pytest. The previously
locked pytest-asyncio `0.26.0` required pytest `<9`; pytest-asyncio `1.3.0` is
the first stable release whose declared range includes pytest 9. No application
or test behavior needed compatibility changes.

The same audit command was run against the Detection Service and Feature
Service development environments after the lock files and environments were
updated. Both returned:

```text
No known vulnerabilities found
```

Regression results with pytest `9.1.1` and pytest-asyncio `1.4.0`:

- Detection Service: 44 passed (43 non-integration plus 1 Kafka integration);
- Feature Service: 30 passed;
- Ruff and Mypy: passed for both services;
- event schema tests: 61 passed.

The updated packages remain development-only and are not installed in either
production service image.
