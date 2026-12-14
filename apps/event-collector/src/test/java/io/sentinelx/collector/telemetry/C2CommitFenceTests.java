package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.nio.file.Files;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerGroupMetadata;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.core.ConsumerFactory;

/** Source-only handoff; no container start, real client, broker, or scheduler. */
class C2CommitFenceTests {
    private static final TopicPartition TP = new TopicPartition("sentinel.telemetry.v2.auth", 0);
    @TempDir Path temp;

    @SuppressWarnings("unchecked")
    private Fixture fixture() throws Exception {
        var scope = new CollectorDeliveryLedger.Scope(UUID.randomUUID(), UUID.randomUUID(),
                "a".repeat(64), "b".repeat(64), Map.of(
                new CollectorDeliveryLedger.Partition("sentinel.telemetry.v2.auth", 0),
                new CollectorDeliveryLedger.Interval(10, 12)));
        var ledger = new CollectorDeliveryLedger(scope, temp.resolve("ledger"), Clock.systemUTC(), 100);
        ConsumerFactory<String, byte[]> rawFactory = mock(ConsumerFactory.class);
        Consumer<String, byte[]> raw = mock(Consumer.class);
        when(rawFactory.getConfigurationProperties()).thenReturn(Map.of("enable.auto.commit", false));
        when(rawFactory.createConsumer(any(), any(), any(), any())).thenReturn(raw);
        when(raw.groupMetadata()).thenReturn(new ConsumerGroupMetadata("offline", 7, "member", java.util.Optional.empty()));
        when(raw.assignment()).thenReturn(Set.of(TP));
        when(raw.poll(any(Duration.class))).thenReturn(ConsumerRecords.empty());
        var factory = new ConcurrentKafkaListenerContainerFactory<String, byte[]>();
        factory.setConsumerFactory(rawFactory);
        CollectorLedgerContainerPolicy.prepareFactory(factory, ledger);
        var guardFailure = new AtomicBoolean();
        var fence = CollectorCommitFence.install(factory, ledger, () -> {
            if (guardFailure.get()) throw new CollectionIntegrityException("TEST_ROOT_UNAVAILABLE");
        }, temp.resolve("journal"), Clock.systemUTC());
        return new Fixture(factory, rawFactory, raw, fence, ledger, scope, guardFailure, temp.resolve("journal"));
    }

    private record Fixture(ConcurrentKafkaListenerContainerFactory<String, byte[]> factory,
            ConsumerFactory<String, byte[]> rawFactory, Consumer<String, byte[]> raw, CollectorCommitFence fence,
            CollectorDeliveryLedger ledger, CollectorDeliveryLedger.Scope scope, AtomicBoolean guardFailure, Path journal) {
        Consumer<?, ?> consumer() {
            return factory.getConsumerFactory().createConsumer("offline", "offline", "0", new Properties());
        }
        CollectorDeliveryLedger.Delivery stored(long offset) {
            var delivery = ledger.observe(new ConsumerRecord<>(TP.topic(), TP.partition(), offset, "key", new byte[0]), scope.runId());
            delivery.stored(Map.of("schema_bundle_sha256", scope.schemaSha256(), "collection_run_id", scope.runId().toString()));
            return delivery;
        }
    }

    @Test void factoryReadsAreSupportedAndOnlyOneWrappedConsumerIsIssued() throws Exception {
        var f = fixture();
        assertThat(f.factory().getConsumerFactory().isAutoCommit()).isFalse();
        assertThat(f.factory().getConsumerFactory().getConfigurationProperties()).containsEntry("enable.auto.commit", false);
        assertThat(f.consumer()).isNotSameAs(f.raw());
        assertThatThrownBy(f::consumer).isInstanceOf(CollectionIntegrityException.class);
        verify(f.rawFactory(), times(1)).createConsumer(any(), any(), any(), any());
        verifyNoInteractions(f.raw());
    }

    @Test void asyncCommitCannotEscapeToDelegateOrCallback() throws Exception {
        var f = fixture();
        var consumer = f.consumer();
        org.apache.kafka.clients.consumer.OffsetCommitCallback callback = mock(
                org.apache.kafka.clients.consumer.OffsetCommitCallback.class);
        assertThatThrownBy(() -> consumer.commitAsync(Map.of(), callback))
                .isInstanceOf(CollectionIntegrityException.class);
        verifyNoInteractions(f.raw(), callback);
        assertThatThrownBy(f.fence()::sealOriginal).isInstanceOf(CollectionIntegrityException.class);
        assertThatThrownBy(f.fence()::sealOriginal).hasMessage("C2_ALREADY_FROZEN");
    }

    @Test void explicitAutoCommitOverrideNeverCreatesRawConsumer() throws Exception {
        var f = fixture();
        var overrides = new Properties();
        overrides.setProperty("enable.auto.commit", "true");
        assertThatThrownBy(() -> f.factory().getConsumerFactory().createConsumer("offline", "offline", "0", overrides))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.rawFactory(), never()).createConsumer(any(), any(), any(), any());
    }

    @Test void cleanupUsesBoundedDelegateCloseExactlyOnceEvenAfterFailedSeal() throws Exception {
        var f = fixture();
        var consumer = f.consumer();
        consumer.close(Duration.ofDays(1));
        f.fence().close();
        assertThatThrownBy(f.fence()::sealOriginal).isInstanceOf(CollectionIntegrityException.class);
        f.fence().close();
        verify(f.raw(), times(1)).close(Duration.ofSeconds(5));
        verifyNoMoreInteractions(f.raw());
    }

    @Test void ackModeDriftIsRejectedAtCommitBoundaryBeforeRawSubmission() throws Exception {
        var f = fixture();
        var consumer = f.consumer();
        f.factory().getContainerProperties().setAckMode(
                org.springframework.kafka.listener.ContainerProperties.AckMode.BATCH);
        assertThatThrownBy(() -> consumer.commitSync(Map.of(), Duration.ofSeconds(1)))
                .isInstanceOf(CollectionIntegrityException.class)
                .hasRootCauseMessage("C2_FACTORY_POLICY_CHANGED");
        verifyNoInteractions(f.raw());
    }

    @Test void rawFactoryAutoCommitDriftIsRejectedAtCommitBoundary() throws Exception {
        var f = fixture();
        var consumer = f.consumer();
        when(f.rawFactory().getConfigurationProperties()).thenReturn(Map.of("enable.auto.commit", true));
        assertThatThrownBy(() -> consumer.commitSync(Map.of(), Duration.ofSeconds(1)))
                .isInstanceOf(CollectionIntegrityException.class);
        verifyNoInteractions(f.raw());
    }

    private static Map<TopicPartition, OffsetAndMetadata> candidate(long next) {
        return Map.of(TP, new OffsetAndMetadata(next));
    }

    @Test void changedGenerationAfterDelegateReturnIsUnknownWithNoRetry() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO);
        var delivery = f.stored(10);
        doAnswer(invocation -> {
            when(f.raw().groupMetadata()).thenReturn(new ConsumerGroupMetadata("offline", 8, "member", java.util.Optional.empty()));
            return null;
        }).when(f.raw()).commitSync(anyMap(), any(Duration.class));
        assertThatThrownBy(() -> delivery.acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1))))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.raw(), times(1)).commitSync(anyMap(), any(Duration.class));
        assertThat(Files.readString(f.journal().resolve("000003.json"))).contains("CALL_UNKNOWN").doesNotContain("CALL_RETURNED");
        assertThatThrownBy(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1)))
                .hasMessage("C2_FENCE_UNAVAILABLE");
    }

    @Test void assignmentLossBeforeSubmissionNeverDelegates() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO);
        var delivery = f.stored(10); when(f.raw().assignment()).thenReturn(Set.of());
        assertThatThrownBy(() -> delivery.acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1))))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.raw(), never()).commitSync(anyMap(), any(Duration.class));
    }

    @Test void sameThreadRevocationInsideDelegatePreventsBoundarySuccess() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO); var delivery = f.stored(10);
        doAnswer(invocation -> { f.ledger().revoke(new CollectorDeliveryLedger.Partition(TP.topic(), 0)); return null; })
                .when(f.raw()).commitSync(anyMap(), any(Duration.class));
        assertThatThrownBy(() -> delivery.acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1))))
                .isInstanceOf(CollectionIntegrityException.class);
        assertThat(Files.readString(f.journal().resolve("000003.json"))).contains("CALL_UNKNOWN");
    }

    @Test void missingActiveAckCannotSubmitEvenWithPinnedGeneration() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO);
        assertThatThrownBy(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1)))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.raw(), never()).commitSync(anyMap(), any(Duration.class));
    }

    @Test void emptyCandidateCannotSubmitDuringActiveAck() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO); var delivery = f.stored(10);
        assertThatThrownBy(() -> delivery.acknowledge(() -> consumer.commitSync(Map.of(), Duration.ofSeconds(1))))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.raw(), never()).commitSync(anyMap(), any(Duration.class));
    }

    @Test void missingDurablePrefixCannotReachBoundary() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO); var delivery = f.stored(11);
        assertThatThrownBy(() -> delivery.acknowledge(() -> consumer.commitSync(candidate(12), Duration.ofSeconds(1))))
                .hasMessage("B2_UNRESOLVED_PREFIX");
        verify(f.raw(), never()).commitSync(anyMap(), any(Duration.class));
    }

    @Test void repeatedOffsetWithFreshAckCannotSubmitTwice() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO);
        f.stored(10).acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1)));
        var repeated = f.stored(10);
        assertThatThrownBy(() -> repeated.acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1))))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.raw(), times(1)).commitSync(anyMap(), any(Duration.class));
    }

    @Test void backwardOffsetWithFreshAckCannotSubmitAfterHigherOffset() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO);
        f.stored(10).acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1)));
        f.stored(11).acknowledge(() -> consumer.commitSync(candidate(12), Duration.ofSeconds(1)));
        var backward = f.stored(10);
        assertThatThrownBy(() -> backward.acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1))))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.raw(), times(2)).commitSync(anyMap(), any(Duration.class));
    }

    @Test void successfulOriginalsSealWithoutAnyLaterCloseAppend() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO);
        f.stored(10).acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1)));
        f.stored(11).acknowledge(() -> consumer.commitSync(candidate(12), Duration.ofSeconds(1)));
        var originals = f.fence().sealOriginal();
        assertThat(originals).hasSize(6);
        f.fence().close();
        try (var files = Files.list(f.journal())) { assertThat(files.count()).isEqualTo(6); }
        verify(f.raw(), times(1)).close(Duration.ofSeconds(5));
    }

    @Test void rebalanceExceptionIsWrappedAndNeverRetried() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO); var delivery = f.stored(10);
        doThrow(new org.apache.kafka.common.errors.RebalanceInProgressException("private-message"))
                .when(f.raw()).commitSync(anyMap(), any(Duration.class));
        assertThatThrownBy(() -> delivery.acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1))))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.raw(), times(1)).commitSync(anyMap(), any(Duration.class));
        assertThat(Files.readString(f.journal().resolve("000003.json"))).contains("CALL_UNKNOWN").doesNotContain("private-message");
    }

    @Test void intentWriteFailurePreventsSubmissionAndPermanentlyInvalidatesSeal() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO); var delivery = f.stored(10);
        Files.createDirectory(f.journal().resolve("000002.json"));
        assertThatThrownBy(() -> delivery.acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1))))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.raw(), never()).commitSync(anyMap(), any(Duration.class));
        assertThatThrownBy(f.fence()::sealOriginal).isInstanceOf(CollectionIntegrityException.class);
        assertThatThrownBy(f.fence()::sealOriginal).hasMessage("C2_ALREADY_FROZEN");
    }

    @Test void tamperedOriginalFailsReadOnlySealAndCannotBeSalvaged() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO);
        f.stored(10).acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1)));
        f.fence().close();
        var original = f.journal().resolve("000002.json");
        Files.writeString(original, "tampered");
        assertThatThrownBy(f.fence()::sealOriginal).isInstanceOf(CollectionIntegrityException.class);
        assertThat(Files.readString(original)).isEqualTo("tampered");
        assertThatThrownBy(f.fence()::sealOriginal).hasMessage("C2_ALREADY_FROZEN");
    }

    @Test void shutdownAndRootLossPreventSubmission() throws Exception {
        var f = fixture(); var consumer = f.consumer(); consumer.poll(Duration.ZERO); var delivery = f.stored(10);
        f.guardFailure().set(true);
        assertThatThrownBy(() -> delivery.acknowledge(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1))))
                .isInstanceOf(CollectionIntegrityException.class);
        verify(f.raw(), never()).commitSync(anyMap(), any(Duration.class));
        assertThatThrownBy(f.fence()::close).isInstanceOf(CollectionIntegrityException.class);
        assertThatThrownBy(() -> consumer.commitSync(candidate(11), Duration.ofSeconds(1)))
                .hasMessage("C2_FENCE_UNAVAILABLE");
    }
}
