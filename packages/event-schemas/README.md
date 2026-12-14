# Event schemas

Versioned JSON Schema Draft 2020-12 contracts for SENTINEL-X events. Producers must validate before publishing and consumers must reject unknown incompatible versions.

`authentication-application-event.schema.json` defines version 1 of the seven
NEXUS-HR authentication Application Events carried on `sentinel.app.security`.
It composes the common envelope without changing the Task 0 envelope version.

The original schema and examples remain version 1 regression artifacts.
`authentication-application-event-v2.schema.json` adds HMAC account
correlation, canonical source IP, explicit authentication result, coarse
failure category, and canonical HTTP metadata without changing the topic or
schema identity.

`credential-stuffing-scenario.schema.json` validates the five inert YAML
experiment manifests under `attack-lab/credential-stuffing/scenarios`.
Semantic tests also enforce deterministic seeds, count consistency, schedule
bounds, synthetic identifiers, documentation-only IPs, ground truth, and future
expected classifications.

`authentication-behavior-feature-snapshot.schema.json` defines Task 3's
strict version 1 source, tenant, and account-transition measurements. It is a
measurement contract only and rejects sensitive data and attack labels.

`credential-stuffing-rule-detection.schema.json` defines Task 4's strict
version 1 deterministic rule judgment published on `sentinel.detections`.
It preserves every matched rule, controlled reason codes, and typed
observed-versus-threshold evidence without credentials or probabilistic scores.

`credential-stuffing-rule-detection-v2.schema.json` preserves those semantics
and adds only the validated canonical source IP required for safe response
provenance. Version 1 remains valid.

`security-campaign-event.schema.json` defines Task 5's version 1 Campaign
Snapshot Event on `sentinel.campaigns`. It carries deterministic identity,
lifecycle, attack stage, ordinal risk, and distinct explainability factors.

`security-campaign-event-v2.schema.json` adds deterministic, deduplicated
`SOURCE_IP` evidence without making source address part of Campaign identity.
`response-command-event.schema.json` and `response-result-event.schema.json`
define Task 6's executable login-only rate-limit command and its
APPLIED/NOOP/FAILED result. Both are strict version 1 contracts.
