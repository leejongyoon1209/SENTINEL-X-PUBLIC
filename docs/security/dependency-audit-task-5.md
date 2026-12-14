# Task 5 dependency audit

## Change

Sentinel Core replaced its direct `org.springframework.kafka:spring-kafka`
declaration with the Spring Boot 4.1 convention
`org.springframework.boot:spring-boot-starter-kafka`. The starter is required
to supply Kafka listener, producer, and configuration auto-configuration; no
explicit dependency version or project major version changed.

Gradle dependency insight resolved:

```text
org.springframework.kafka:spring-kafka:4.1.0
org.apache.kafka:kafka-clients:4.2.1
```

No npm or Python dependency changed in Task 5.

## Advisory review

OSV advisory `GHSA-xq69-5h5v-x9x4` / `CVE-2026-41731` identifies affected
Spring Kafka 4.0 releases through 4.0.5; the resolved 4.1.0 line is outside the
published affected range:

<https://osv.dev/vulnerability/GHSA-xq69-5h5v-x9x4>

OSV advisory `GHSA-5qcv-4rpc-jp93` identifies affected Apache Kafka client
versions before the fixed 4.2.0 release; the resolved client is 4.2.1:

<https://osv.dev/vulnerability/GHSA-5qcv-4rpc-jp93>

Docker Scout 1.18.3 is installed locally, but `docker scout cves` required a
Docker ID login and therefore did not produce a complete image CVE report.
This authentication limitation is not treated as a clean image scan. A future
baseline review can repeat the image scan in an authenticated environment.
