# Campaign transactional outbox

## Reliability boundary

Task 5 directly published a Campaign Event after its campaign transaction
committed. A process crash between those operations could leave durable
campaign state with no durable publication obligation. Task 5.1 removes that
intent-loss window with a PostgreSQL transactional outbox.

For every `CREATED`, `UPDATED`, `ESCALATED`, or `CLOSED` revision, one database
transaction stores the `security_campaign` mutation, the `campaign_detection`
relation when applicable, and a `campaign_outbox` row. An outbox insert failure
rolls back the campaign and detection changes. The Detection Kafka offset is
acknowledged only after this transaction commits.

## Immutable event payload

The Campaign Event v1 is built and serialized while its campaign revision is
being persisted. Its deterministic UUIDv5 `event_id`, target topic, and full
JSON payload are stored in the outbox row. A delayed revision N publication is
therefore never rebuilt from a later revision N+1 campaign row. Retries send the
stored payload without mutation.

## Publisher and locking

`CampaignOutboxPublisher` polls at a configurable fixed delay and considers at
most the configured batch size. Selection excludes a campaign revision while
an earlier revision for that campaign is still pending. Each candidate is then
loaded with `FOR UPDATE SKIP LOCKED` in its own transaction. Only that row lock
is held during the bounded Kafka acknowledgment wait, preventing concurrent
workers from normally sending the same pending row at the same time without a
new workflow state or distributed lock.

On a transport failure, `attempt_count` and `last_attempt_at` are updated while
the row remains `PENDING`. A later poll retries it. On Kafka acknowledgment, the
same metadata is updated and the row becomes `PUBLISHED` with `published_at`.
Published rows are retained for auditability.

## Delivery guarantee

Campaign state and publication intent are atomic. Kafka delivery is
**at-least-once and not exactly-once**. Kafka may accept a record immediately
before the process or status-update transaction fails. The row then remains
`PENDING` and the identical payload is sent again. Downstream consumers must
deduplicate using the deterministic Campaign Event `event_id`.

Kafka unavailability does not roll back already committed campaign state and
does not require the Detection Event to be recreated. The outbox remains
pending and recovers on a later poll. Failures log identifiers and categories,
not payloads.

## Known limitations

- Duplicate Campaign Events remain possible.
- There is no distributed scheduler leader election.
- Published rows are retained indefinitely; cleanup and archival are deferred.
- Strict global ordering across campaigns is not claimed.
- Correlation remains Credential Stuffing only; cross-family and low-and-slow
  behavior are deferred.
- Automated response is not implemented.
