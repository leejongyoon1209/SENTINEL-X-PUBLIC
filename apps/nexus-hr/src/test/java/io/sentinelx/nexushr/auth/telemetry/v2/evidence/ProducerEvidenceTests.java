package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

class ProducerEvidenceTests {
    @TempDir Path temp;
    private static final Instant NOW = Instant.parse("2026-10-15T00:00:02Z");
    private static final UUID RUN = UUID.fromString("11111111-1111-4111-8111-111111111111");
    private static final UUID NORMAL = UUID.fromString("99999999-9999-4999-8999-999999999999");
    private static final UUID TENANT = UUID.fromString("22222222-2222-4222-8222-222222222222");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private final AuthTelemetryOutboxRepository repository = mock(AuthTelemetryOutboxRepository.class);
    private final AuthTelemetryOutboxTransport transport = mock(AuthTelemetryOutboxTransport.class);
    private final AuthTelemetryPublicationProperties properties = new AuthTelemetryPublicationProperties(
            true, NORMAL, "sentinel.telemetry.v2.auth", true, Duration.ofSeconds(1), Duration.ofSeconds(5), 3, 10);

    @AfterEach void clear() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) TransactionSynchronizationManager.clearSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(false);
    }

    static ProducerEvidence.Scope scope() {
        var epoch = new ProducerEvidence.Epoch("synthetic-v1", "synthetic-epoch");
        return new ProducerEvidence.Scope(RUN, TENANT, "a".repeat(64), "b".repeat(64), "c".repeat(64),
                Map.of("SOURCE", epoch, "ACTOR", epoch, "ACCOUNT", epoch, "INSTANCE", epoch), Set.of(),
                Instant.parse("2026-10-15T00:00:00Z"), Instant.parse("2026-10-15T00:01:00Z"));
    }

    static RequestTelemetryContext context(UUID tenant) {
        var context = new RequestTelemetryContext("1".repeat(32), RequestIdOrigin.APPLICATION_GENERATED,
                Instant.parse("2026-10-15T00:00:00Z"), "nexus-hr");
        context.enrichTenant(tenant);
        return context;
    }

    private ProducerEvidence evidence(int limit) throws Exception {
        return new ProducerEvidence(scope(), new ProducerEvidenceJournal(temp.resolve("journal"), limit), CLOCK);
    }

    private AuthTelemetryDurabilityService durability(ProducerEvidence evidence) {
        var key = new TelemetryV2Properties.DomainKey("", "synthetic-v1", "synthetic-epoch");
        var privacy = new TelemetryV2Properties(true, "test", "ingress", "nexus-hr", key, key, key, key);
        return new AuthTelemetryDurabilityService(properties, privacy,
                new AuthTelemetrySourceEventFactory(new ObjectMapper(), CLOCK, privacy), repository, CLOCK, evidence);
    }

    static void begin() {
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);
    }

    static void finish(int status) {
        var callbacks = TransactionSynchronizationManager.getSynchronizations();
        callbacks.forEach(callback -> callback.afterCompletion(status));
        TransactionSynchronizationManager.clearSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(false);
    }

    private List<JsonNode> rows() throws Exception {
        List<JsonNode> rows = new ArrayList<>();
        try (var files = Files.list(temp.resolve("journal"))) {
            for (Path path : files.sorted().toList()) rows.add(new ObjectMapper().readTree(Files.readString(path)));
        }
        return rows;
    }

    @Test void sourceObservationsShareDurableJournalWithoutInventingIngestOrTenantService() throws Exception {
        var evidence = evidence(32);
        for (String source : List.of("AUTH", "HTTP_REQUEST", "HTTP_RESPONSE", "APPLICATION", "DATABASE", "SYSTEM_RESOURCE"))
            evidence.sourceObservation(source, source.equals("SYSTEM_RESOURCE") ? "SERVICE" : "TENANT",
                    "ACTIVATED", null, null, null);
        UUID original = UUID.randomUUID();
        evidence.sourceObservation("SYSTEM_RESOURCE", "SERVICE", "OBSERVATION", original, NOW, null);
        evidence.sourceObservation("SYSTEM_RESOURCE", "SERVICE", "PERSISTENCE_FAILED", original, NOW, null);
        assertThat(rows()).hasSize(8);
        var row = rows().get(6);
        assertThat(row.path("event_id").asText()).isEqualTo(original.toString());
        assertThat(row.path("tenant_id").isNull()).isTrue();
        assertThat(row.path("ingest_time").isNull()).isTrue();
        assertThat(row.path("collection_epoch").isNull()).isTrue();
        assertThat(row.path("observer_epoch").asText()).isEqualTo(rows().get(0).path("observer_epoch").asText());
        assertThat(row.path("sequence").asInt()).isEqualTo(7);
        assertThat(row.toString()).doesNotContain("password", "account_key", "HEALTHY", "COMPLETE");
        assertThat(evidence.fence()).isFalse();
    }

    @Test void sourceObservationFailureAndScopeRejectInsteadOfInventingSuccess() throws Exception {
        var evidence = evidence(1);
        evidence.sourceObservation("AUTH", "TENANT", "ACTIVATED", null, null, null);
        assertThatThrownBy(() -> evidence.sourceObservation("AUTH", "TENANT", "DEACTIVATED", null, null, null))
                .hasMessage("B1_SOURCE_OBSERVATION_UNAVAILABLE");
        assertThat(rows()).hasSize(1);
        assertThatThrownBy(() -> evidence.requireSourceRun(NORMAL)).hasMessage("B1_SOURCE_RUN_MISMATCH");
        assertThatThrownBy(() -> evidence.sourceObservation("SYSTEM_RESOURCE", "TENANT", "OBSERVATION", null, null, null))
                .hasMessage("B1_SOURCE_OBSERVATION_INVALID");
        assertThatThrownBy(() -> evidence.sourceObservation("AUTH", "TENANT", "OBSERVATION", null, null, null))
                .hasMessage("B1_SOURCE_OBSERVATION_SCOPE");
        new ProducerEvidence().sourceObservation("AUTH", "TENANT", "ACTIVATED", null, null, null);
    }

    private UUID create(ProducerEvidence evidence) {
        var context = context(TENANT);
        evidence.enroll(context, scope(), Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth"));
        begin();
        durability(evidence).independently(context, AuthTelemetryObservation.attempt());
        finish(TransactionSynchronization.STATUS_COMMITTED);
        var id = ArgumentCaptor.forClass(UUID.class);
        verify(repository).insert(id.capture(), eq(RUN), any(), any(), any(), eq(NOW));
        return id.getValue();
    }

    @Test void actualFactoryOriginalUuidAndCommittedOutboxAreSeparateWitnesses() throws Exception {
        var evidence = evidence(100);
        UUID id = create(evidence);
        assertThat(rows().stream().map(row -> row.path("kind").asText())).containsExactly("SOURCE_INTENT", "CREATED", "OUTBOX_TX");
        assertThat(rows().get(1).path("event_id").asText()).isEqualTo(id.toString());
        assertThat(rows().get(2).path("data").path("update").asText()).isEqualTo("COMMITTED");
        assertThat(evidence.fence()).isTrue();
        assertThat(rows().toString()).doesNotContain("secret", "Bearer", "password", "payload\"");
    }

    @Test void normalContextWithSameRequestIdCannotInheritResearchEnrollment() throws Exception {
        var evidence = evidence(100);
        var enrolled = context(TENANT);
        evidence.enroll(enrolled, scope(), Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth"));
        durability(evidence).independently(context(TENANT), AuthTelemetryObservation.attempt());
        verify(repository).insert(any(), eq(NORMAL), any(), any(), any(), any());
        assertThat(rows()).isEmpty();
    }

    @Test void wrongTenantFixtureAndNormalRunCollisionRejectBeforeCapture() throws Exception {
        var evidence = evidence(100);
        assertThatThrownBy(() -> evidence.enroll(context(UUID.randomUUID()), scope(),
                Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth"))).hasMessage("B1_CONTEXT_SCOPE");
        var wrong = new ProducerEvidence.Scope(RUN, TENANT, "d".repeat(64), scope().schemaSha256(), scope().scopeSha256(),
                scope().epochs(), Set.of(), scope().start(), scope().end());
        assertThatThrownBy(() -> evidence.enroll(context(TENANT), wrong,
                Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth"))).hasMessage("B1_ENROLLMENT_INVALID");
        assertThatThrownBy(() -> evidence.requireSeparateNormalRun(RUN)).hasMessage("B1_NORMAL_RUN_COLLISION");
        assertThat(rows()).isEmpty();
    }

    @Test void ackThenRollbackAndSameIdRetryRetainBothPhysicalAttempts() throws Exception {
        var evidence = evidence(100);
        UUID id = create(evidence);
        var pending = new AuthTelemetryOutboxRepository.Pending(id, RUN, properties.topic(), "1".repeat(32),
                "synthetic", "d".repeat(64), 0);
        when(repository.lock(id)).thenReturn(Optional.of(pending));
        var service = new AuthTelemetryOutboxAttemptService(repository, transport, properties, CLOCK, evidence);
        doThrow(new IllegalStateException("secret synthetic rollback")).doNothing().when(repository).published(id, NOW);
        begin();
        assertThatThrownBy(() -> service.publish(id)).hasMessage("secret synthetic rollback");
        finish(TransactionSynchronization.STATUS_ROLLED_BACK);
        begin(); service.publish(id); finish(TransactionSynchronization.STATUS_COMMITTED);
        verify(transport, times(2)).publish(pending);
        assertThat(rows().stream().filter(row -> row.path("kind").asText().equals("SEND_TX"))
                .map(row -> row.path("data").path("update").asText())).containsExactly("ROLLED_BACK", "COMMITTED");
        assertThat(rows().stream().filter(row -> row.path("kind").asText().equals("SEND_INTENT"))
                .allMatch(row -> row.path("event_id").asText().equals(id.toString()))).isTrue();
        assertThat(evidence.fence()).isFalse();
        assertThat(rows().toString()).doesNotContain("secret synthetic rollback");
    }

    @Test void exhaustedAmbiguousSendRecordsUnknownAndLossOnlyAfterCommit() throws Exception {
        var evidence = evidence(100);
        UUID id = create(evidence);
        var pending = new AuthTelemetryOutboxRepository.Pending(id, RUN, properties.topic(), "1".repeat(32), "safe", "d".repeat(64), 2);
        when(repository.lock(id)).thenReturn(Optional.of(pending));
        doThrow(new IllegalStateException("secret timeout")).when(transport).publish(pending);
        begin(); new AuthTelemetryOutboxAttemptService(repository, transport, properties, CLOCK, evidence).publish(id);
        assertThat(rows().stream().anyMatch(row -> row.path("kind").asText().equals("LOSS"))).isFalse();
        finish(TransactionSynchronization.STATUS_COMMITTED);
        assertThat(rows().stream().filter(row -> row.path("kind").asText().equals("SEND_OUTCOME"))
                .map(row -> row.path("data").path("outcome").asText())).containsExactly("UNKNOWN");
        assertThat(rows().getLast().path("data").path("category").asText()).isEqualTo("TERMINAL_DELIVERY_FAILED");
    }

    @Test void failedPersistenceHasDurableLossWithoutInventingReplacementCanonicalUuid() throws Exception {
        var evidence = evidence(100);
        doThrow(new IllegalStateException("secret insert failure")).when(repository).insert(any(), any(), any(), any(), any(), any());
        var context = context(TENANT);
        evidence.enroll(context, scope(), Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth"));
        begin(); durability(evidence).independently(context, AuthTelemetryObservation.attempt());
        finish(TransactionSynchronization.STATUS_ROLLED_BACK);
        assertThat(rows().stream().filter(row -> row.path("kind").asText().equals("LOSS"))
                .map(row -> row.path("data").path("category").asText())).containsExactly("PERSISTENCE_FAILED");
        assertThat(rows().toString()).doesNotContain("secret insert failure");
        assertThat(evidence.uncertain()).isTrue();
    }

    @Test void journalBudgetFailureCannotBecomeZeroLossOrSuccessfulFence() throws Exception {
        var evidence = evidence(1);
        create(evidence);
        assertThat(evidence.uncertain()).isTrue();
        assertThat(evidence.fence()).isFalse();
        assertThat(rows()).hasSize(1);
    }

    @Test void terminalLossWriterFailureRemainsUnknownAndDoesNotAlterApplicationRetryPolicy() throws Exception {
        var evidence = evidence(5);
        UUID id = create(evidence);
        var pending = new AuthTelemetryOutboxRepository.Pending(id, RUN, properties.topic(), "1".repeat(32), "safe", "d".repeat(64), 2);
        when(repository.lock(id)).thenReturn(Optional.of(pending));
        doThrow(new IllegalStateException("sensitive timeout")).when(transport).publish(pending);
        begin(); new AuthTelemetryOutboxAttemptService(repository, transport, properties, CLOCK, evidence).publish(id);
        finish(TransactionSynchronization.STATUS_COMMITTED);
        verify(repository).failed(id, NOW, NOW.plusSeconds(5), true, "KAFKA_SEND_FAILED");
        assertThat(rows()).hasSize(5);
        assertThat(rows().stream().anyMatch(row -> row.path("kind").asText().equals("LOSS"))).isFalse();
        assertThat(evidence.fence()).isFalse();
        assertThat(evidence.uncertain()).isTrue();
    }

    @Test void wrongAccountEpochAndRunCannotBeEnrolled() throws Exception {
        var evidence = evidence(100);
        var foreignAccount = context(TENANT);
        foreignAccount.enrichAccount(new io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier(
                io.sentinelx.nexushr.auth.telemetry.v2.PseudonymDomain.ACCOUNT, "a".repeat(64), "synthetic-v1", "synthetic-epoch"));
        assertThatThrownBy(() -> evidence.enroll(foreignAccount, scope(), Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth")))
                .hasMessage("B1_ACCOUNT_SCOPE");
        var wrongEpoch = context(TENANT);
        wrongEpoch.enrichSource(new io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier(
                io.sentinelx.nexushr.auth.telemetry.v2.PseudonymDomain.SOURCE, "a".repeat(64), "synthetic-v1", "wrong"));
        assertThatThrownBy(() -> evidence.enroll(wrongEpoch, scope(), Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth")))
                .hasMessage("B1_CONTEXT_EPOCH");
        var wrongRun = new ProducerEvidence.Scope(NORMAL, TENANT, scope().fixtureSha256(), scope().schemaSha256(), scope().scopeSha256(),
                scope().epochs(), Set.of(), scope().start(), scope().end());
        assertThatThrownBy(() -> evidence.enroll(context(TENANT), wrongRun, Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth")))
                .hasMessage("B1_ENROLLMENT_INVALID");
    }

    @Test void fenceAccountsForInFlightWorkAndBlocksNewWorkWithoutStoppingNormalTraffic() throws Exception {
        var evidence = evidence(100);
        var context = context(TENANT);
        evidence.enroll(context, scope(), Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth"));
        begin();
        var operation = evidence.source(context, "AUTH", "AUTHENTICATION_ATTEMPT");
        operation.transaction("OUTBOX_TX");
        assertThat(evidence.fence()).isFalse();
        assertThat(evidence.allowSource(context)).isFalse();
        assertThat(evidence.allowSource(context(TENANT))).isTrue();
        assertThat(evidence.allowPublication(RUN)).isFalse();
        assertThat(evidence.allowPublication(NORMAL)).isTrue();
        finish(TransactionSynchronization.STATUS_UNKNOWN);
        assertThat(evidence.uncertain()).isTrue();
    }

    @Test void processInterruptionLeavesUnfinishedIntentAndNeverReopensRoot() throws Exception {
        var evidence = evidence(100);
        var context = context(TENANT);
        evidence.enroll(context, scope(), Map.of("AUTH:AUTHENTICATION_ATTEMPT", "synthetic-auth"));
        evidence.source(context, "AUTH", "AUTHENTICATION_ATTEMPT");
        assertThat(evidence.fence()).isFalse();
        assertThatThrownBy(() -> new ProducerEvidenceJournal(temp.resolve("journal"), 100))
                .isInstanceOf(java.nio.file.FileAlreadyExistsException.class);
    }

    @Test void unsafeJournalRootsRejectBeforeAnyRemoteOrTraversalAccess() {
        assertThatThrownBy(() -> new ProducerEvidenceJournal(Path.of("\\\\uncontacted.invalid\\share\\journal"), 100))
                .hasMessage("B1_JOURNAL_CONFIGURATION");
        assertThatThrownBy(() -> new ProducerEvidenceJournal(temp.resolve("..").resolve("journal"), 100))
                .hasMessage("B1_JOURNAL_CONFIGURATION");
        assertThatThrownBy(() -> new ProducerEvidenceJournal(Path.of("relative"), 100))
                .hasMessage("B1_JOURNAL_CONFIGURATION");
    }

    @Test void scopedCountersRejectGlobalRowsAndDoNotInflateCreationForRetries() {
        var row = new ProducerOutboxSnapshot.Row("AUTH", UUID.randomUUID(), RUN, "d".repeat(64), NOW, "PUBLISHED", 3);
        assertThat(ProducerOutboxSnapshot.counts(List.of(row), RUN, "AUTH"))
                .isEqualTo(new ProducerOutboxSnapshot.Counts(1, 1, 0, 0, 0, 3, 2));
        assertThatThrownBy(() -> ProducerOutboxSnapshot.counts(List.of(row), NORMAL, "AUTH"))
                .hasMessage("B1_COUNTER_RUN_MISMATCH");
    }
}
