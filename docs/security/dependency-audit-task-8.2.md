# Task 8.2 dependency audit

## Scope

Task 8.2 adds offline research dependencies only to
`tools/behavioral-dataset/pyproject.toml`: NumPy, scikit-learn, and PyTorch. No
production service dependency or container image changes.

The universal uv lock resolves NumPy 2.5.2, scikit-learn 1.9.0, SciPy 1.18.1, and
PyTorch 2.13.0. PyTorch's Linux CUDA transitive packages remain platform-gated; the
verified Windows experiment environment installed and used CPU PyTorch.

## Audit

On 2026-09-03, the frozen lock was exported with all dependency groups and local
editable projects omitted, then audited with `pip-audit`:

```text
python -m uv export --frozen --all-groups --no-emit-local --no-hashes \
  --output-file <temporary-requirements>
python -m uv tool run pip-audit -r <temporary-requirements>
```

Result: `No known vulnerabilities found`. The temporary requirements file was
deleted after the audit. This is a point-in-time advisory-database result, not a
guarantee of future safety. Re-run the audit before any baseline or runtime proposal.
