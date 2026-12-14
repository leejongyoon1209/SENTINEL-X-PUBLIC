# Credential stuffing experiment fixtures

These YAML files are data contracts, not an attack tool. Each fixture fixes a
seed, relative request schedule, synthetic account template, documentation-only
source addresses, outcome counts, ground truth, and future expected detector
classification. No arbitrary hostname, address, or credential input exists.

The files are validated against
`packages/event-schemas/schemas/credential-stuffing-scenario.schema.json` plus
semantic consistency tests. A future local-only runner may derive the same
ordered synthetic sequence from the manifest's seed and schedule, but Task 2
does not send traffic or calculate detections.
