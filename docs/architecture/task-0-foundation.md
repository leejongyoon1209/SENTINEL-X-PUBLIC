# Task 0 foundation

NEXUS-HR models the protected HR SaaS boundary. Event Collector will validate, redact, publish, and dead-letter events. Feature Service will aggregate request/session/entity features. Detection Service exposes an empty detector-registry boundary. Sentinel Core is a modular monolith for future correlation, campaigns, risk, policy, and administration. Security Console is the administrative shell.

Synchronous operations use REST through Nginx. Security telemetry uses Kafka asynchronously for decoupling and replay. NEXUS-HR and Sentinel Core have separate credentials, databases, and migrations; cross-database reads are prohibited.

Event schemas are source-controlled Draft 2020-12 contracts. Producers validate envelopes, consumers select supported versions, and incompatible changes require versioning. Task 0 fixes the monorepo, Kafka KRaft, PostgreSQL, Redis, JSON Schema, and modular-monolith decisions while excluding Kubernetes, cloud services, OpenSearch, object storage, monitoring stacks, and external LLM APIs.

