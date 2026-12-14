# Credential Stuffing campaign correlation

## Scope

Sentinel Core consumes Credential Stuffing Detection Event v1 from
`sentinel.detections`, correlates compatible evidence, and publishes Security
Campaign Snapshot Event v1 to `sentinel.campaigns`. The implementation supports
only `CREDENTIAL_STUFFING`; it is not an AI model and its risk score is not a
probability.

## Correlation and event time

Campaign scope is tenant, attack family, compatible evidence, and event-time
proximity. Source address and account are intentionally not identity keys.
For an event at or after the campaign tail, the gap from `last_detection_at`
must be at most ten minutes. A late event is accepted only when it is not more
than ten minutes before the campaign start. Accepted late events use minimum
and maximum event time for campaign bounds and cannot regress stage or risk.

The inactivity close boundary is inclusive: elapsed time greater than or equal
to ten minutes closes the campaign. A closed campaign is immutable. Later
activity creates a new deterministic campaign ID anchored to the new first
detection.

## Identity and idempotency

Campaign and Campaign Event IDs are UUIDv5 values from fixed namespaces and
canonical inputs. Campaign identity includes tenant, attack family, anchor
detection ID, and a v1 discriminator. Publication identity includes campaign
ID, revision, action, and a v1 discriminator.

PostgreSQL table `campaign_detection` has `detection_event_id` as its primary
key. A replay therefore does not change counts, patterns, time bounds, stage,
risk, revision, or publication state. Tenant/family advisory transaction locks,
campaign row `FOR UPDATE`, and revision-checked writes prevent concurrent
creation and lost updates.

## Lifecycle, stage, and patterns

- `ACTIVE`: concentrated or distributed credential attack evidence.
- `ESCALATED`: at least one `SUCCESS_TRANSITION` raised the stage to
  `POSSIBLE_ACCOUNT_COMPROMISE`.
- `CLOSED`: an inactivity sweep closed the campaign.

`CONCENTRATED` and `DISTRIBUTED` are distinct accumulated patterns.
`SUCCESS_TRANSITION` is a progression signal, not a pattern, and means only
possible compromise—not confirmed account takeover.

## Explainable ordinal risk

Risk is deterministic and capped at 95:

```text
30 base
+ 5 CONCENTRATED
+10 DISTRIBUTED
+30 POSSIBLE_ACCOUNT_COMPROMISE
+ 0 / 5 / 10 / 15 for 1-4 / 5-9 / 10-19 / 20+ unique detections
+ 0 / 5 / 10 / 15 for max account spread <10 / 10-19 / 20-49 / 50+
```

The stored risk is the maximum of its previous and recalculated value. Severity
is LOW 0-29, MEDIUM 30-49, HIGH 50-74, and CRITICAL 75-100. Risk factors state
which base, pattern, progression, persistence, and spread components apply.

## Kafka processing and invalid input

For a valid record, campaign state, the detection relation, and an immutable
Campaign Event outbox row commit in one PostgreSQL transaction. The Detection
input offset is acknowledged after that commit. A separate publisher sends the
stored payload and marks the outbox row published after Kafka acknowledges it.
Duplicate records are acknowledged without a new outbox row or publication.
Unsupported schema, version, type, or malformed records are logged without
payload content, skipped, and acknowledged. Task 5 does not introduce a new
global DLQ policy.

## Known limitations

Campaign Event publication is at-least-once, not exactly-once. A crash after
Kafka accepts a record but before PostgreSQL records `PUBLISHED` causes the same
immutable payload and deterministic event ID to be sent again. Downstream
consumers must deduplicate by `event_id`.

The close sweep has no distributed leader election. Row locks make duplicate
state mutation safe, but production-scale scheduler ownership is out of scope.
Published outbox rows are retained indefinitely; cleanup and archival are out
of scope.
Only Credential Stuffing is correlated. Low-and-slow detection coverage,
cross-family campaigns, and automated response remain future work.
