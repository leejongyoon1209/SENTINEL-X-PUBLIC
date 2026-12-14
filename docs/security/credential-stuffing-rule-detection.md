# Credential Stuffing rule detection

Detection Service consumes only
`sentinel.authentication-behavior.feature-snapshot` version 1 records with
event type `AUTHENTICATION_BEHAVIOR_FEATURE_SNAPSHOT` from
`sentinel.features.entity`. Its default consumer group is
`sentinel-detection-service-v1`. Positive judgments are published to
`sentinel.detections` as `sentinel.credential-stuffing.rule-detection` version
1 events.

## Rules and defaults

- `CREDENTIAL_STUFFING_CONCENTRATED_V1`: source attempts >= 12, unique failed
  accounts >= 8, failure rate >= 0.80, and attempt velocity >= 2.0 per minute.
- `CREDENTIAL_STUFFING_DISTRIBUTED_V1`: tenant attempts >= 30, failures >= 20,
  unique failed accounts >= 15, failure sources >= 5, and failure rate >= 0.75.
- `CREDENTIAL_STUFFING_SUCCESS_TRANSITION_V1`: success after at least one
  recent failure, plus either source failed-account spread >= 6 and failure
  rate >= 0.70, or tenant failed-account spread >= 10 and failure rate >= 0.70.

Every threshold is validated external configuration. Counts and velocity must
not be negative; rates must be within zero and one. Invalid values fail service
configuration rather than being normalized.

High failure rate, recent failures, a success transition, or repeated failures
against one account cannot independently trigger this detector. Broad account
spread, and for the distributed rule broad source spread, are mandatory
false-positive guards.

## Explainability and event identity

One Feature Snapshot produces zero or one Detection Event. All matching rule
IDs are retained. Primary variant precedence is `SUCCESS_TRANSITION`, then
`DISTRIBUTED`, then `CONCENTRATED`. Reason codes are merged in controlled order
without duplicates. Evidence entries identify the matched rule, feature name,
observed value, comparison operator, and configured threshold. No confidence,
risk score, raw credential, username, email, token, or secret is emitted.

The detector ID is `credential-stuffing-rule-detector`, version `1`. Event IDs
are UUIDv5 using namespace `e492a05f-b68d-5cfe-a2df-7604e0c6ba43` and canonical
name `<feature_snapshot_id>:credential-stuffing-rule-detector:v1`. Detection
time may change on retry; identity does not.

## Kafka processing

Automatic commit and offset storage are disabled. The worker validates and
evaluates each record, waits for positive output acknowledgement, then commits
the input offset synchronously. Valid negative snapshots commit without an
output. Unsupported or malformed records are logged as `SKIPPED`, distinct
from a negative security judgment, and committed under the existing local
service convention because no Detection Service dead-letter publisher exists.
Processing or publication failures seek the input offset without committing.

This is at-least-once processing. A crash after publication but before commit
can produce a duplicate with the same event ID. Sentinel Core does not yet
deduplicate these events.

## Deterministic scenario results

The complete Task 2 fixture sequences produce these threshold-crossing counts:

| Scenario | Detection events | Primary variants |
|---|---:|---|
| CS-NORMAL-001 | 0 | none |
| CS-MISTAKE-001 | 0 | none |
| CS-STUFFING-001 | 25 | 25 CONCENTRATED |
| CS-DISTRIBUTED-001 | 31 | 27 DISTRIBUTED, 4 SUCCESS_TRANSITION |
| CS-SUCCESS-001 | 13 | 12 CONCENTRATED, 1 SUCCESS_TRANSITION |

These counts follow the supplied schedules and default thresholds; thresholds
were not tuned to alter the counts.

## Known limitations

Thresholds are initially hand-defined and have not been empirically calibrated.
Evaluation uses five small deterministic scenarios. There is no campaign,
global risk score, automated response, UI, ML, or other attack detector in this
task.
