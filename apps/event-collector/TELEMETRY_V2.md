# Telemetry v2 collector foundation

This package is the transport-neutral durability boundary for Research v2 telemetry. It validates one of the six closed source-observation contracts, assigns the collector receipt time, invokes one canonicalizer, and persists canonical evidence before reporting a durable result.

It does not instrument production services, normalize routes or SQL, create pseudonyms, or generate Dataset v2. AUTH, HTTP request/response, APPLICATION, DATABASE and SYSTEM_RESOURCE Kafka adapters feed original value bytes and separate topic/partition/offset metadata into this core.

## Durability and idempotency

The collection-run-scoped key is `(telemetry_source, event_id)`. A first payload is accepted once, an exact replay increments durable duplicate evidence, and a different payload hash is quarantined as a conflict and rejects the run. Canonical files are append-only, LF-terminated canonical JSON with sidecar SHA-256 files. Registry entries contain their own integrity hash and are replaced atomically.

Promotion orders the canonical checksum and record before the registry. A checksum promoted without its data record is uncommitted transaction debris and is discarded during restart; a data record without its checksum is an integrity failure. Reconciliation then scans and verifies canonical evidence, rejects registry entries without matching evidence, and reconstructs a missing registry entry after a crash between canonical promotion and registry persistence. Files left under `.staging` or atomic-write `.partial` files are never treated as accepted evidence. Any ambiguous or corrupt durable state fails closed.

Quarantine stores only controlled failure metadata, validated identifiers when available, transport coordinates, byte length, and a SHA-256 digest. It never stores the received record. The run manifest binds the schema bundle hash, collector revision, six input topics, and one declared key version/epoch for each pseudonym purpose; inconsistent epochs reject the run.

Production and replay call the same `TelemetryCanonicalizer`. Replay supplies an explicit `ingest_time`; no second Python or offline canonicalizer exists. Dataset v2 reads only validated canonical envelopes and performs no source normalization.

## Six-source Kafka transport and completeness

The AUTH, HTTP_REQUEST, HTTP_RESPONSE, APPLICATION, DATABASE and SYSTEM_RESOURCE listeners require the trusted `sentinel-collection-run-id` header to equal the configured run. A mismatch is privacy-safely quarantined. Each consumer uses manual immediate acknowledgement in this order: canonical/duplicate/quarantine evidence becomes durable, then `offsets.json` is atomically updated, then acknowledgement is requested and recorded. A sink or ledger failure throws without acknowledgement. Offset evidence is reloaded after restart and records first/last processed offsets, a compact contiguous range, duplicate/quarantine/conflict counts, failures, gaps and the acknowledgement-requested boundary. It deliberately does not claim a broker commit that the process cannot independently prove. A non-contiguous observed offset rejects progress instead of silently treating a gap as complete.

The run header is transport metadata and is never accepted from an HTTP client or copied into the source event. At-least-once replay yields a durable duplicate for identical event ID and source hash; a different payload for the same identity yields a conflict and rejects the run. Invalid payloads are never retained in quarantine—only controlled metadata, byte length and SHA-256 are persisted.

## Explicit research-run finalization

Ordinary process shutdown never seals a collection run. The local research
operator first stops workload generation and obtains bounded producer drain,
then stops the live collector. A separate invocation of the same collector
image sets `SENTINEL_TELEMETRY_V2_COLLECTOR_FINALIZE_ENABLED=true`, disables
Kafka listener startup, and invokes the collector-owned finalization runner.
The configured run UUID is trusted configuration; no public HTTP seal endpoint
or client-supplied run identifier exists.

An OS file lock outside the evidence directory prevents live collection and
finalization from opening the same run concurrently. Finalization refuses a
REJECTED or interrupted FINALIZING run, unresolved staging/temp artifacts,
metadata drift, conflict/quarantine evidence, or integrity mismatch. The valid
transition is `COLLECTING -> FINALIZING -> SEALED`. Failure after FINALIZING
stays fail-closed and is never auto-sealed. Repeating finalization against the
same unchanged SEALED inventory verifies it without regeneration.

`SHA256SUMS.txt` uses sorted normalized relative paths and LF-terminated
`<sha256>  <path>` lines. It covers canonical/sidecar, registry, offset,
`run.json`, and `manifest.json` evidence and excludes itself. Sealing proves
immutable captured evidence, not full Kafka broker interval completeness.
