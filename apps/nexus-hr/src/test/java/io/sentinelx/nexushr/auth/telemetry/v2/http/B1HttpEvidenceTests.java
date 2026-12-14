package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidenceJournal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import tools.jackson.databind.ObjectMapper;

class B1HttpEvidenceTests {
    @TempDir Path temp;
    private static final Instant NOW = Instant.parse("2026-10-15T00:00:02Z");
    private static final UUID RUN = UUID.fromString("11111111-1111-4111-8111-111111111111");
    private static final UUID NORMAL = UUID.fromString("99999999-9999-4999-8999-999999999999");
    private static final UUID TENANT = UUID.fromString("22222222-2222-4222-8222-222222222222");
    private final HttpTelemetryOutboxRepository repository = mock(HttpTelemetryOutboxRepository.class);

    private static void assertNoHttpStatus(tools.jackson.databind.JsonNode row) {
        assertThat(row.has("status")).isFalse();
        assertThat(row.path("data").has("status")).isFalse();
    }

    @Test void statusPrivacyCheckPreservesOriginalUuidDigits() throws Exception {
        var mapper = new ObjectMapper();
        assertNoHttpStatus(mapper.readTree("{\"event_id\":\"6082df5b-a401-4f81-b1d0-983a35a36bcf\",\"data\":{}}"));
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                assertNoHttpStatus(mapper.readTree("{\"data\":{\"status\":401}}")))
                .isInstanceOf(AssertionError.class);
    }

    @AfterEach void clear() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) TransactionSynchronizationManager.clearSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(false);
    }

    @Test void fenceClosingBetweenAdmissionAndIngressPreventsDatabaseWrite() throws Exception {
        var epoch = new ProducerEvidence.Epoch("synthetic-v1", "synthetic-epoch");
        var scope = new ProducerEvidence.Scope(RUN, TENANT, "a".repeat(64), "b".repeat(64), "c".repeat(64),
                Map.of("SOURCE", epoch, "ACTOR", epoch, "ACCOUNT", epoch, "INSTANCE", epoch), Set.of(), NOW.minusSeconds(2), NOW.plusSeconds(60));
        var evidence = spy(new ProducerEvidence(scope, new ProducerEvidenceJournal(temp.resolve("race-journal"), 100), Clock.fixed(NOW, ZoneOffset.UTC)));
        var context = new RequestTelemetryContext("1".repeat(32), RequestIdOrigin.APPLICATION_GENERATED, NOW.minusSeconds(2), "nexus-hr");
        context.enrichTenant(TENANT);
        evidence.enroll(context, scope, Map.of("HTTP_REQUEST:HTTP_REQUEST", "synthetic-op-1"));
        var first = new java.util.concurrent.atomic.AtomicBoolean(true);
        doAnswer(call -> {
            boolean admitted = (boolean) call.callRealMethod();
            if(first.getAndSet(false))evidence.fence();
            return admitted;
        }).when(evidence).allowSource(context);
        var key = new TelemetryV2Properties.DomainKey("", "synthetic-v1", "synthetic-epoch");
        var privacy = new TelemetryV2Properties(true, "test", "ingress", "nexus-hr", key, key, key, key);
        var properties = new HttpTelemetryProperties(true, NORMAL, true, null, null, 3, 10);
        new HttpTelemetryDurabilityService(properties,privacy,new HttpTelemetrySourceEventFactory(new ObjectMapper(),privacy),repository,
                Clock.fixed(NOW,ZoneOffset.UTC),evidence).recordIngress(context);
        verifyNoInteractions(repository);
        assertThat(evidence.uncertain()).isTrue();
    }

    @Test void actualHttpFactoryAndTransportPreserveDistinctSourceUuidsAndScopedRun() throws Exception {
        var mapper = new ObjectMapper();
        var template = mapper.readTree(Files.readString(Path.of("../../tools/research-v2/f1-runtime-preflight/p1-example-evidence-synthetic.json")));
        var epoch = new ProducerEvidence.Epoch("synthetic-v1", "synthetic-epoch");
        var scope = new ProducerEvidence.Scope(RUN, TENANT, "a".repeat(64), "b".repeat(64), template.path("events").get(0).path("scope_sha256").asText(),
                Map.of("SOURCE", epoch, "ACTOR", epoch, "ACCOUNT", epoch, "INSTANCE", epoch), Set.of(),
                NOW.minusSeconds(2), Instant.parse(template.path("scope").path("end_exclusive").asText()));
        var evidence = new ProducerEvidence(scope, new ProducerEvidenceJournal(temp.resolve("journal"), 100), Clock.fixed(NOW, ZoneOffset.UTC));
        var context = new RequestTelemetryContext("1".repeat(32), RequestIdOrigin.APPLICATION_GENERATED, NOW.minusSeconds(2), "nexus-hr");
        context.enrichTenant(TENANT);
        evidence.enroll(context, scope, Map.of("HTTP_REQUEST:HTTP_REQUEST", "synthetic-op-1", "HTTP_RESPONSE:HTTP_RESPONSE", "synthetic-op-2"));
        var key = new TelemetryV2Properties.DomainKey("", "synthetic-v1", "synthetic-epoch");
        var privacy = new TelemetryV2Properties(true, "test", "ingress", "nexus-hr", key, key, key, key);
        var properties = new HttpTelemetryProperties(true, NORMAL, true, null, null, 3, 10);
        var service = new HttpTelemetryDurabilityService(properties, privacy,
                new HttpTelemetrySourceEventFactory(new ObjectMapper(), privacy), repository, Clock.fixed(NOW, ZoneOffset.UTC), evidence);
        var observation = new HttpTelemetryObservation("POST", "/api/auth/login", 0, true, 401, 0, true, 100,
                "COMPLETED", null, NOW);
        begin(); service.recordIngress(context); finish();
        begin(); UUID request = service.persistRequest(context, observation); finish();
        begin(); UUID response = service.persistResponse(context, observation); finish();
        begin(); service.recordTerminal(context,NOW,request,response); finish();
        assertThat(request).isNotEqualTo(response);
        verify(repository).insert(eq(request), eq(RUN), eq(HttpTelemetryProperties.REQUEST_TOPIC), any(), any(), eq(NOW));
        verify(repository).insert(eq(response), eq(RUN), eq(HttpTelemetryProperties.RESPONSE_TOPIC), any(), any(), eq(NOW));
        var transport = mock(HttpTelemetryOutboxTransport.class);
        when(repository.lock(request)).thenReturn(Optional.of(new HttpTelemetryOutboxRepository.Pending(
                request, RUN, HttpTelemetryProperties.REQUEST_TOPIC, context.requestId(), "safe", "d".repeat(64), 0)));
        begin(); new HttpTelemetryOutboxAttemptService(repository, transport, properties, Clock.fixed(NOW, ZoneOffset.UTC), evidence).publish(request); finish();
        when(repository.lock(response)).thenReturn(Optional.of(new HttpTelemetryOutboxRepository.Pending(
                response, RUN, HttpTelemetryProperties.RESPONSE_TOPIC, context.requestId(), "safe", "d".repeat(64), 0)));
        begin(); new HttpTelemetryOutboxAttemptService(repository, transport, properties, Clock.fixed(NOW, ZoneOffset.UTC), evidence).publish(response); finish();
        verify(transport, times(2)).publish(any());
        assertThat(evidence.fence()).isTrue();
        try (var paths = Files.list(temp.resolve("journal"))) {
            String all = String.join("", paths.sorted().map(path -> {
                try { return Files.readString(path); } catch (java.io.IOException failure) { throw new java.io.UncheckedIOException(failure); }
            }).toList());
            assertThat(all).contains(request.toString(), response.toString(), "SEND_OUTCOME", "ACK");
            assertThat(all).doesNotContain("AUTHENTICATION", "api/auth/login");
        }
        try (var paths = Files.list(temp.resolve("journal"))) {
            for (Path path : paths.toList()) {
                assertNoHttpStatus(mapper.readTree(Files.readString(path)));
            }
        }
        // Fresh synthetic source-format handoff for the independent Python bridge, retained under build/.
        Path export = Path.of("build/b1-offline-fixtures").resolve(UUID.randomUUID().toString()).toAbsolutePath();
        Files.createDirectories(export);
        var bundle = mapper.createObjectNode();
        bundle.put("schema_version", "f1-b1-offline-export-v1"); bundle.put("origin", "SYNTHETIC");
        bundle.set("scope", template.path("scope")); bundle.set("custody", template.path("custody"));
        var journal = bundle.putArray("journal");
        var boxes = bundle.putArray("outbox");
        try (var paths = Files.list(temp.resolve("journal"))) {
            for (Path path : paths.sorted().toList()) {
                var row = mapper.readTree(Files.readString(path)); journal.add(row);
                if (row.path("kind").asText().equals("CREATED")) {
                    var box = boxes.addObject();
                    box.put("record_ref", "box-" + row.path("event_id").asText());
                    box.put("scope_sha256", scope.scopeSha256());
                    box.put("telemetry_source", row.path("telemetry_source").asText());
                    box.put("event_id", row.path("event_id").asText());
                    box.put("collection_run_id", RUN.toString());
                    box.put("outbox_payload_sha256", row.path("data").path("outbox_payload_sha256").asText());
                    box.put("created_at", "2026-10-15T00:00:02.000000Z"); box.put("status", "PUBLISHED"); box.put("attempt_count", 1);
                }
            }
        }
        var lifecycle = bundle.putArray("lifecycle").addObject();
        lifecycle.put("record_ref", "b1-http-lifecycle"); lifecycle.put("scope_sha256", scope.scopeSha256());
        lifecycle.put("request_id", context.requestId()); lifecycle.put("ingress_time", "2026-10-15T00:00:00.000000Z");
        lifecycle.put("terminal_at", "2026-10-15T00:00:02.000000Z"); lifecycle.put("state", "TERMINAL_COMPLETE");
        lifecycle.put("request_event_id", request.toString()); lifecycle.put("response_event_id", response.toString());
        Files.writeString(export.resolve("bundle.json"), mapper.writeValueAsString(bundle), java.nio.file.StandardOpenOption.CREATE_NEW);
        Files.copy(Path.of("../../tools/research-v2/f1-runtime-preflight/p1-example-anchor-synthetic.json"), export.resolve("anchor.json"));
        System.out.println("B1_OFFLINE_FIXTURE=" + export);
    }

    private static void begin() {
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);
    }

    private static void finish() {
        TransactionSynchronizationManager.getSynchronizations().forEach(callback -> callback.afterCompletion(TransactionSynchronization.STATUS_COMMITTED));
        TransactionSynchronizationManager.clearSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(false);
    }
}
