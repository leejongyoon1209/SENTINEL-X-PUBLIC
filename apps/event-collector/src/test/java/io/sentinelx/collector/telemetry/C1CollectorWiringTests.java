package io.sentinelx.collector.telemetry;

import static io.sentinelx.collector.telemetry.TelemetryTestSupport.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.core.ConsumerFactory;
import org.springframework.kafka.listener.ConsumerAwareRebalanceListener;
import org.springframework.kafka.listener.ContainerProperties;
import org.springframework.kafka.support.Acknowledgment;

/** Actual Spring factory/container APIs with offline consumer and ACK doubles; never starts a container. */
class C1CollectorWiringTests {
    static final String TOPIC = "sentinel.telemetry.v2.auth";
    @TempDir Path temp;

    CollectorDeliveryLedger ledger() throws Exception {
        return new CollectorDeliveryLedger(new CollectorDeliveryLedger.Scope(RUN_ID, UUID.randomUUID(),
                "a".repeat(64), "b".repeat(64), Map.of(new CollectorDeliveryLedger.Partition(TOPIC, 0),
                new CollectorDeliveryLedger.Interval(10, 20))), temp.resolve("ledger"), Clock.systemUTC(), 100);
    }
    @SuppressWarnings("unchecked")
    ConcurrentKafkaListenerContainerFactory<String, byte[]> factory() {
        ConsumerFactory<String, byte[]> consumers = mock(ConsumerFactory.class);
        when(consumers.getConfigurationProperties()).thenReturn(Map.of("enable.auto.commit", false));
        var factory = new ConcurrentKafkaListenerContainerFactory<String, byte[]>();
        factory.setConsumerFactory(consumers);
        return factory;
    }
    ConsumerRecord<String, byte[]> record(long offset) { return new ConsumerRecord<>(TOPIC, 0, offset, "key", new byte[0]); }
    void stored(CollectorDeliveryLedger.Delivery delivery) {
        delivery.stored(Map.of("schema_bundle_sha256", "a".repeat(64), "collection_run_id", RUN_ID.toString()));
    }

    @Test void actualFactoryCopiesDedicatedPolicyAndNormalFactoryKeepsDefaults() throws Exception {
        var normal = factory(); var normalMode = normal.getContainerProperties().getAckMode();
        var ledger = ledger(); var dedicated = factory();
        CollectorLedgerContainerPolicy.prepareFactory(dedicated, ledger, spec());
        var container = dedicated.createContainer(TOPIC);
        CollectorLedgerContainerPolicy.requirePrepared(container, ledger);
        assertThat(container.isAutoStartup()).isFalse();
        assertThat(container.getContainerProperties().isSyncCommits()).isTrue();
        assertThat(normal.getContainerProperties().getAckMode()).isEqualTo(normalMode);
        assertThat(normal.getContainerProperties().getConsumerRebalanceListener()).isNull();
        var errors = (CollectorLedgerContainerPolicy.GuardedErrorHandler) container.getCommonErrorHandler();
        assertThat(errors.isAckAfterHandle()).isFalse();
        assertThat(errors.commitRecoveryEnabled()).isFalse();
        container.getContainerProperties().setAsyncAcks(true);
        assertThatThrownBy(() -> CollectorLedgerContainerPolicy.requirePrepared(container, ledger))
                .hasMessage("B2_CONTAINER_POLICY_UNPREPARED");
    }

    @Test void factoryCustomizerRefusesLaterUnsafeConfiguration() throws Exception {
        var ledger = ledger(); var factory = factory();
        CollectorLedgerContainerPolicy.prepareFactory(factory, ledger);
        factory.getContainerProperties().setSyncCommits(false);
        assertThatThrownBy(() -> factory.createContainer(TOPIC)).hasMessage("B2_CONTAINER_POLICY_UNPREPARED");
    }

    @Test void actualErrorHandlerCallbackRevokesEvenDurableWorkAndNeverRecovers() throws Exception {
        var ledger = ledger(); var factory = factory();
        CollectorLedgerContainerPolicy.prepareFactory(factory, ledger);
        var container = factory.createContainer(TOPIC);
        var delivery = ledger.observe(record(10), RUN_ID); stored(delivery);
        assertThatThrownBy(() -> container.getCommonErrorHandler().handleRemaining(new IllegalStateException("secret"),
                List.of(record(10)), null, container)).hasMessage("C1_ERROR_HANDLER_FAILED_CLOSED");
        var ack = mock(Acknowledgment.class);
        assertThatThrownBy(() -> delivery.acknowledge(ack::acknowledge)).hasMessage("B2_ACK_NOT_ELIGIBLE");
        verifyNoInteractions(ack);
    }

    @Test void actualRebalanceCallbacksCannotResurrectOldDeliveryOnAssignment() throws Exception {
        var ledger = ledger(); var factory = factory();
        CollectorLedgerContainerPolicy.prepareFactory(factory, ledger);
        var container = factory.createContainer(TOPIC);
        var delivery = ledger.observe(record(10), RUN_ID); stored(delivery);
        var callback = (ConsumerAwareRebalanceListener) container.getContainerProperties().getConsumerRebalanceListener();
        var partitions = List.of(new TopicPartition(TOPIC, 0));
        callback.onPartitionsRevokedBeforeCommit(null, partitions);
        callback.onPartitionsAssigned(null, partitions);
        assertThatThrownBy(() -> delivery.acknowledge(() -> fail("stale ACK"))).hasMessage("B2_ACK_NOT_ELIGIBLE");
        assertThatThrownBy(() -> ledger.observe(record(10), RUN_ID)).hasMessage("B2_PARTITION_REVOKED");
        callback.onPartitionsLost(null, partitions);
    }

    @Test void dedicatedScopeCannotFallThroughToListenerUntrackedAck() throws Exception {
        var ledger = ledger();
        ledger.bindDedicated(spec());
        assertThatThrownBy(() -> ledger.observe(new ConsumerRecord<>(TOPIC, 1, 10, "key", new byte[0]), RUN_ID))
                .hasMessage("C1_PARTITION_NOT_SELECTED");
        assertThat(new CollectorDeliveryLedger().observe(record(10), RUN_ID)).isNull();
    }

    @Test void actualContainerListenerRoutesThroughNativeHandlerAndLedgerBeforeAck() throws Exception {
        var ledger = ledger(); var factory = factory();
        CollectorLedgerContainerPolicy.prepareFactory(factory, ledger);
        var container = factory.createContainer(TOPIC);
        var core = mock(TelemetryCollectorCore.class);
        when(core.deliveryProof(any())).thenReturn(Map.of("schema_bundle_sha256", "a".repeat(64),
                "collection_run_id", RUN_ID.toString()));
        var properties = mock(AuthCollectorProperties.class);
        when(properties.collectionRunId()).thenReturn(RUN_ID);
        var handler = new KafkaAuthTelemetryListener(core, mock(OffsetEvidenceStore.class), properties, ledger);
        org.springframework.kafka.listener.AcknowledgingMessageListener<String, byte[]> listener = handler::receive;
        container.setupMessageListener(listener);
        var input = record(10);
        input.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,
                RUN_ID.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        var ack = mock(Acknowledgment.class);
        assertThat(container.getContainerProperties().getMessageListener()).isSameAs(listener);
        ((org.springframework.kafka.listener.AcknowledgingMessageListener<String, byte[]>)
                container.getContainerProperties().getMessageListener()).onMessage(input, ack);
        verify(core).ingest(any(), any());
        verify(ack).acknowledge();
    }

    @Test void sealRequiresCompleteAcknowledgedIntervalAndFreezesOriginalBytes() throws Exception {
        var ledger = ledger(); ledger.bindDedicated(spec());
        for (long offset = 10; offset < 20; offset++) {
            var delivery = ledger.observe(record(offset), RUN_ID); stored(delivery); delivery.acknowledge(() -> {});
        }
        var bytes = ledger.sealOriginal();
        assertThat(bytes).hasSize(41);
        for (var entry : bytes.entrySet())
            assertThat(entry.getValue()).isEqualTo(java.nio.file.Files.readAllBytes(temp.resolve("ledger").resolve(entry.getKey())));
        assertThatThrownBy(() -> ledger.observe(record(10), RUN_ID)).hasMessage("C1_LEDGER_FROZEN");
    }

    @Test void incompleteSealIsTerminal() throws Exception {
        var ledger = ledger(); ledger.bindDedicated(spec());
        assertThatThrownBy(ledger::sealOriginal).hasMessage("C1_LEDGER_INCOMPLETE");
        assertThatThrownBy(() -> ledger.observe(record(10), RUN_ID)).hasMessage("C1_LEDGER_FROZEN");
    }

    @Test void tamperedOriginalCannotSeal() throws Exception {
        var ledger = ledger(); ledger.bindDedicated(spec());
        for (long offset = 10; offset < 20; offset++) {
            var delivery = ledger.observe(record(offset), RUN_ID); stored(delivery); delivery.acknowledge(() -> {});
        }
        java.nio.file.Files.writeString(temp.resolve("ledger/000001.json"), "tampered");
        assertThatThrownBy(ledger::sealOriginal).hasMessage("C1_LEDGER_ORIGINAL_INVALID");
    }

    @Test void sealRejectsDurableButUnacknowledgedAttemptEvenWhenLaterAckCoversOffset() throws Exception {
        var ledger = ledger(); ledger.bindDedicated(spec());
        for (long offset = 10; offset < 20; offset++) {
            var delivery = ledger.observe(record(offset), RUN_ID); stored(delivery);
            if (offset != 10) delivery.acknowledge(() -> {});
        }
        assertThatThrownBy(ledger::sealOriginal).hasMessage("C1_LEDGER_INCOMPLETE");
    }

    @Test void callbackEvidenceFailureStillInvalidatesEveryPartitionAndRetainsCause() throws Exception {
        var ledger = ledger(); var factory = factory();
        CollectorLedgerContainerPolicy.prepareFactory(factory, ledger, spec());
        var container = factory.createContainer(TOPIC);
        var delivery = ledger.observe(record(10), RUN_ID); stored(delivery);
        java.nio.file.Files.createFile(temp.resolve("ledger/000004.json"));
        var primary = new IllegalStateException("private failure");
        assertThatThrownBy(() -> container.getCommonErrorHandler().handleOne(primary, record(10), null, container))
                .hasMessage("C1_ERROR_HANDLER_FAILED_CLOSED").hasCause(primary);
        assertThat(primary.getSuppressed()).hasSize(1);
        assertThatThrownBy(() -> delivery.acknowledge(() -> fail("revoked ACK")))
                .hasMessage("B2_ACK_NOT_ELIGIBLE");
    }

    @Test void unresolvedPrefixAndOffThreadAckCannotReachFrameworkAcknowledgment() throws Exception {
        var ledger = ledger(); ledger.bindDedicated(spec()); var early = ledger.observe(record(10), RUN_ID);
        var later = ledger.observe(record(11), RUN_ID); stored(later);
        var ack = mock(Acknowledgment.class);
        assertThatThrownBy(() -> later.acknowledge(ack::acknowledge)).hasMessage("B2_UNRESOLVED_PREFIX");
        stored(early);
        var failure = new AtomicReference<Throwable>();
        var thread = new Thread(() -> { try { early.acknowledge(ack::acknowledge); } catch (Throwable ex) { failure.set(ex); } });
        thread.start(); thread.join(5000);
        assertThat(thread.isAlive()).isFalse();
        assertThat(failure.get()).hasMessage("C1_ASYNC_ACK_FORBIDDEN");
        verifyNoInteractions(ack);
        early.acknowledge(ack::acknowledge);
        verify(ack).acknowledge();
    }
}
