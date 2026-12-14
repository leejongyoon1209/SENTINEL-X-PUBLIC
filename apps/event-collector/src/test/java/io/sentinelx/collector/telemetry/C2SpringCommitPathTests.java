package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import io.micrometer.observation.ObservationRegistry;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Collection;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ScheduledFuture;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerGroupMetadata;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.clients.consumer.RetriableCommitFailedException;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.RebalanceInProgressException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.core.ConsumerFactory;
import org.springframework.kafka.listener.AcknowledgingMessageListener;
import org.springframework.kafka.listener.ContainerProperties;
import org.springframework.kafka.listener.GenericMessageListener;
import org.springframework.kafka.listener.KafkaMessageListenerContainer;
import org.springframework.kafka.listener.ListenerType;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.scheduling.TaskScheduler;

/** Installed Spring methods, offline doubles only: never starts a container or consumer loop. */
class C2SpringCommitPathTests {
    @TempDir Path temp;
    static final String TOPIC = "sentinel.telemetry.v2.auth";
    static final TopicPartition PARTITION = new TopicPartition(TOPIC, 0);
    static final Duration TIMEOUT = Duration.ofSeconds(1);
    static final Map<TopicPartition, OffsetAndMetadata> COMMIT =
            Map.of(PARTITION, new OffsetAndMetadata(11));

    @Test void originalRebalanceFailureReturnsNormallyAndDefersUntilFrameworkRetry() throws Exception {
        var raw = rawConsumer();
        doThrow(new RebalanceInProgressException("offline rebalance")).doNothing()
                .when(raw).commitSync(COMMIT, TIMEOUT);
        var spring = new SpringHarness(raw);

        spring.commit();

        assertThat(spring.deferred()).containsExactlyEntriesOf(COMMIT);
        verify(raw).commitSync(COMMIT, TIMEOUT);
        spring.invoke("checkRebalanceCommits");
        verify(raw, times(2)).commitSync(COMMIT, TIMEOUT);
        assertThat(spring.deferred()).isEmpty();
        spring.assertNeverStarted();
    }

    @Test void originalRetriableFailureRetriesInsideActualDoCommitSync() throws Exception {
        var raw = rawConsumer();
        doThrow(new RetriableCommitFailedException("offline retriable failure")).doNothing()
                .when(raw).commitSync(COMMIT, TIMEOUT);
        var spring = new SpringHarness(raw);

        spring.commit();

        verify(raw, times(2)).commitSync(COMMIT, TIMEOUT);
        assertThat(spring.deferred()).isEmpty();
        spring.assertNeverStarted();
    }

    @Test void originalOffConsumerThreadAcknowledgmentQueuesAndLaterHandleAcksCommits() throws Exception {
        var raw = rawConsumer();
        var spring = new SpringHarness(raw);
        var record = new ConsumerRecord<String, byte[]>(TOPIC, 0, 10, "key", new byte[0]);
        // A distinct, unstarted Thread models the consumer-thread identity without creating workers.
        spring.set("consumerThread", new Thread("offline-consumer-identity"));
        var acknowledgment = spring.acknowledgment(record);

        acknowledgment.acknowledge();

        assertThat(spring.acks()).containsExactly(record);
        verify(raw, never()).commitSync(anyMap(), any(Duration.class));
        spring.set("consumerThread", Thread.currentThread());
        spring.invoke("handleAcks");
        assertThat(spring.acks()).isEmpty();
        verify(raw).commitSync(COMMIT, TIMEOUT);
        spring.assertNeverStarted();
    }

    @SuppressWarnings("unchecked")
    static Consumer<String, byte[]> rawConsumer() {
        Consumer<String, byte[]> raw = mock(Consumer.class);
        when(raw.assignment()).thenReturn(java.util.Set.of(PARTITION));
        when(raw.metrics()).thenReturn(Map.of());
        when(raw.groupMetadata()).thenReturn(new ConsumerGroupMetadata("c2-offline", 1, "offline-member", Optional.empty()));
        when(raw.poll(any(Duration.class))).thenReturn(ConsumerRecords.empty());
        return raw;
    }

    @Test void wrappedActualSpringAcknowledgmentCrossesBoundaryExactlyOnce() throws Exception {
        var wrapped = new WrappedHarness(temp);
        var delivery = wrapped.storedDelivery();
        var acknowledgment = wrapped.spring.acknowledgment(wrapped.record);

        delivery.acknowledge(acknowledgment::acknowledge);

        verify(wrapped.raw).commitSync(COMMIT, TIMEOUT);
        assertThat(wrapped.spring.deferred()).isEmpty();
        assertThat(wrapped.phases(wrapped.journal)).contains("COMMIT_INTENT", "CALL_RETURNED")
                .doesNotContain("CALL_UNKNOWN");
        assertThat(wrapped.phases(wrapped.ledgerRoot)).contains("ACK_RETURNED").doesNotContain("ACK_UNKNOWN");
        wrapped.assertOffline();
    }

    @Test void wrappedRebalanceFailureEscapesActualSpringCatchWithoutDeferral() throws Exception {
        assertWrappedFailure(new RebalanceInProgressException("offline rebalance"));
    }

    @Test void wrappedRetriableFailureEscapesActualSpringCatchWithoutRetry() throws Exception {
        assertWrappedFailure(new RetriableCommitFailedException("offline retriable failure"));
    }

    void assertWrappedFailure(RuntimeException original) throws Exception {
        var wrapped = new WrappedHarness(temp);
        doThrow(original).when(wrapped.raw).commitSync(COMMIT, TIMEOUT);
        var delivery = wrapped.storedDelivery();
        var acknowledgment = wrapped.spring.acknowledgment(wrapped.record);

        assertThatThrownBy(() -> delivery.acknowledge(acknowledgment::acknowledge))
                .isInstanceOf(CollectionIntegrityException.class).hasMessage("C2_COMMIT_FAILED").hasCause(original);

        assertThat(wrapped.spring.deferred()).isEmpty();
        wrapped.spring.invoke("checkRebalanceCommits");
        verify(wrapped.raw, times(1)).commitSync(COMMIT, TIMEOUT);
        assertThatThrownBy(() -> delivery.acknowledge(acknowledgment::acknowledge))
                .isInstanceOf(CollectionIntegrityException.class);
        assertThatThrownBy(wrapped.spring::commit).isInstanceOf(CollectionIntegrityException.class);
        verify(wrapped.raw, times(1)).commitSync(COMMIT, TIMEOUT);
        assertThat(wrapped.phases(wrapped.journal)).contains("COMMIT_INTENT", "CALL_UNKNOWN")
                .doesNotContain("CALL_RETURNED");
        assertThat(wrapped.phases(wrapped.ledgerRoot)).contains("ACK_UNKNOWN").doesNotContain("ACK_RETURNED");
        assertThatThrownBy(wrapped.ledger::sealOriginal).hasMessage("C1_LEDGER_INCOMPLETE");
        wrapped.assertOffline();
    }

    @Test void wrappedQueuedSpringAcknowledgmentCannotCommitAfterAckScopeEnds() throws Exception {
        var wrapped = new WrappedHarness(temp);
        var delivery = wrapped.storedDelivery();
        var acknowledgment = wrapped.spring.acknowledgment(wrapped.record);
        wrapped.spring.set("consumerThread", new Thread("offline-consumer-identity"));

        assertThatThrownBy(() -> delivery.acknowledge(acknowledgment::acknowledge))
                .hasMessage("C2_ACK_WITHOUT_COMMIT");
        assertThat(wrapped.spring.acks()).containsExactly(wrapped.record);
        wrapped.spring.set("consumerThread", Thread.currentThread());
        assertThatThrownBy(() -> wrapped.spring.invoke("handleAcks"))
                .isInstanceOf(CollectionIntegrityException.class).hasMessage("C2_COMMIT_FAILED");

        verify(wrapped.raw, never()).commitSync(anyMap(), any(Duration.class));
        assertThat(wrapped.spring.deferred()).isEmpty();
        assertThat(wrapped.phases(wrapped.ledgerRoot)).contains("ACK_UNKNOWN").doesNotContain("ACK_RETURNED");
        wrapped.assertOffline();
    }

    @Test void wrappedSpringAcknowledgmentRechecksPollPinnedGenerationBeforeDelegateCommit() throws Exception {
        var wrapped = new WrappedHarness(temp);
        var delivery = wrapped.storedDelivery();
        var acknowledgment = wrapped.spring.acknowledgment(wrapped.record);
        when(wrapped.raw.groupMetadata()).thenReturn(
                new ConsumerGroupMetadata("c2-offline", 2, "offline-member", Optional.empty()));

        assertThatThrownBy(() -> delivery.acknowledge(acknowledgment::acknowledge))
                .isInstanceOf(CollectionIntegrityException.class).hasMessage("C2_COMMIT_FAILED")
                .hasRootCauseMessage("C2_GENERATION_CHANGED");

        verify(wrapped.raw, never()).commitSync(anyMap(), any(Duration.class));
        assertThat(wrapped.spring.deferred()).isEmpty();
        assertThat(wrapped.phases(wrapped.ledgerRoot)).contains("ACK_UNKNOWN").doesNotContain("ACK_RETURNED");
        wrapped.assertOffline();
    }

    @Test void wrappedSpringAcknowledgmentRechecksAssignmentBeforeDelegateCommit() throws Exception {
        var wrapped = new WrappedHarness(temp);
        var delivery = wrapped.storedDelivery();
        var acknowledgment = wrapped.spring.acknowledgment(wrapped.record);
        when(wrapped.raw.assignment()).thenReturn(java.util.Set.of());

        assertThatThrownBy(() -> delivery.acknowledge(acknowledgment::acknowledge))
                .isInstanceOf(CollectionIntegrityException.class).hasMessage("C2_COMMIT_FAILED")
                .hasRootCauseMessage("C2_GENERATION_CHANGED");

        verify(wrapped.raw, never()).commitSync(anyMap(), any(Duration.class));
        assertThat(wrapped.spring.deferred()).isEmpty();
        assertThat(wrapped.phases(wrapped.ledgerRoot)).contains("ACK_UNKNOWN").doesNotContain("ACK_RETURNED");
        wrapped.assertOffline();
    }

    static final class WrappedHarness {
        final Consumer<String, byte[]> raw = rawConsumer();
        final CollectorDeliveryLedger ledger;
        final CollectorCommitFence fence;
        final SpringHarness spring;
        final Path ledgerRoot;
        final Path journal;
        final ConsumerRecord<String, byte[]> record = new ConsumerRecord<>(TOPIC, 0, 10, "key", new byte[0]);

        @SuppressWarnings("unchecked")
        WrappedHarness(Path root) throws Exception {
            ledgerRoot = root.resolve("ledger");
            journal = root.resolve("commit-journal");
            ledger = new CollectorDeliveryLedger(new CollectorDeliveryLedger.Scope(TelemetryTestSupport.RUN_ID,
                    UUID.fromString("90000000-0000-4000-8000-000000000002"), "a".repeat(64), "b".repeat(64),
                    Map.of(new CollectorDeliveryLedger.Partition(TOPIC, 0),
                            new CollectorDeliveryLedger.Interval(10, 11))), ledgerRoot, Clock.systemUTC(), 100);
            ConsumerFactory<String, byte[]> original = mock(ConsumerFactory.class);
            when(original.getConfigurationProperties()).thenReturn(Map.of("enable.auto.commit", false));
            when(original.isAutoCommit()).thenReturn(false);
            when(original.createConsumer(any(), any(), any(), any())).thenReturn(raw);
            var factory = new ConcurrentKafkaListenerContainerFactory<String, byte[]>();
            factory.setConsumerFactory(original);
            CollectorLedgerContainerPolicy.prepareFactory(factory, ledger);
            fence = CollectorCommitFence.install(factory, ledger, () -> {}, journal, Clock.systemUTC());
            @SuppressWarnings("unchecked")
            Consumer<String, byte[]> proxy = (Consumer<String, byte[]>) factory.getConsumerFactory()
                    .createConsumer("c2-offline", "", "", new java.util.Properties());
            spring = new SpringHarness(proxy);
            // Controlled fake poll pins ownership; no listener loop, worker, broker, or network.
            assertThat(proxy.poll(Duration.ZERO)).isEmpty();
        }

        CollectorDeliveryLedger.Delivery storedDelivery() {
            var delivery = ledger.observe(record, TelemetryTestSupport.RUN_ID);
            delivery.storeIntent();
            delivery.stored(Map.of("schema_bundle_sha256", "a".repeat(64),
                    "collection_run_id", TelemetryTestSupport.RUN_ID.toString()));
            return delivery;
        }

        java.util.List<String> phases(Path directory) throws Exception {
            try (var paths = Files.list(directory)) {
                return paths.sorted().map(path -> {
                    try { return TelemetryTestSupport.MAPPER.readTree(Files.readAllBytes(path)).path("phase").asText(); }
                    catch (java.io.IOException failure) { throw new java.io.UncheckedIOException(failure); }
                }).toList();
            }
        }

        void assertOffline() {
            spring.assertNeverStarted();
            verify(raw).poll(Duration.ZERO);
            verify(raw, never()).close();
        }
    }

    static final class SpringHarness {
        final Consumer<String, byte[]> consumer;
        final KafkaMessageListenerContainer<String, byte[]> container;
        final Object listenerConsumer;
        final Class<?> type;

        @SuppressWarnings("unchecked")
        SpringHarness(Consumer<String, byte[]> consumer) throws Exception {
            this.consumer = consumer;
            ConsumerFactory<String, byte[]> factory = mock(ConsumerFactory.class);
            when(factory.getConfigurationProperties()).thenReturn(Map.of("enable.auto.commit", false));
            when(factory.isAutoCommit()).thenReturn(false);
            when(factory.createConsumer(any(), any(), any(), any())).thenReturn(consumer);
            TaskScheduler scheduler = mock(TaskScheduler.class);
            doReturn(mock(ScheduledFuture.class)).when(scheduler)
                    .scheduleAtFixedRate(any(Runnable.class), any(Duration.class));
            var properties = new ContainerProperties(TOPIC);
            properties.setGroupId("c2-offline");
            properties.setAckMode(ContainerProperties.AckMode.MANUAL_IMMEDIATE);
            properties.setSyncCommits(true);
            properties.setSyncCommitTimeout(TIMEOUT);
            properties.setCommitRetries(1);
            properties.setAssignmentCommitOption(ContainerProperties.AssignmentCommitOption.NEVER);
            properties.setScheduler(scheduler);
            properties.setMicrometerEnabled(false);
            AcknowledgingMessageListener<String, byte[]> listener = (record, ack) -> {};
            properties.setMessageListener(listener);
            container = new KafkaMessageListenerContainer<>(factory, properties);
            container.setAutoStartup(false);
            type = Class.forName(KafkaMessageListenerContainer.class.getName() + "$ListenerConsumer");
            Constructor<?> constructor = type.getDeclaredConstructor(KafkaMessageListenerContainer.class,
                    GenericMessageListener.class, ListenerType.class, ObservationRegistry.class);
            constructor.setAccessible(true);
            listenerConsumer = constructor.newInstance(container, listener, ListenerType.ACKNOWLEDGING,
                    ObservationRegistry.NOOP);
            ((Collection<TopicPartition>) get("assignedPartitions")).add(PARTITION);
            set("consumerThread", Thread.currentThread());
            assertThat(get("consumer")).isSameAs(consumer);
        }

        void commit() throws Exception {
            invoke("doCommitSync", new Class<?>[] {Map.class, int.class}, COMMIT, 0);
        }

        @SuppressWarnings("unchecked")
        Map<TopicPartition, OffsetAndMetadata> deferred() throws Exception {
            return (Map<TopicPartition, OffsetAndMetadata>) get("commitsDuringRebalance");
        }

        @SuppressWarnings("unchecked")
        BlockingQueue<ConsumerRecord<String, byte[]>> acks() throws Exception {
            return (BlockingQueue<ConsumerRecord<String, byte[]>>) get("acks");
        }

        Acknowledgment acknowledgment(ConsumerRecord<String, byte[]> record) throws Exception {
            Class<?> acknowledgmentType = Class.forName(type.getName() + "$ConsumerAcknowledgment");
            Constructor<?> constructor = acknowledgmentType.getDeclaredConstructor(type, ConsumerRecord.class);
            constructor.setAccessible(true);
            return (Acknowledgment) constructor.newInstance(listenerConsumer, record);
        }

        Object get(String name) throws Exception {
            Field field = type.getDeclaredField(name);
            field.setAccessible(true);
            return field.get(listenerConsumer);
        }

        void set(String name, Object value) throws Exception {
            Field field = type.getDeclaredField(name);
            field.setAccessible(true);
            field.set(listenerConsumer, value);
        }

        void invoke(String name) throws Exception { invoke(name, new Class<?>[0]); }

        void invoke(String name, Class<?>[] parameterTypes, Object... arguments) throws Exception {
            Method method = type.getDeclaredMethod(name, parameterTypes);
            method.setAccessible(true);
            try { method.invoke(listenerConsumer, arguments); }
            catch (InvocationTargetException failure) {
                if (failure.getCause() instanceof Exception cause) throw cause;
                if (failure.getCause() instanceof Error cause) throw cause;
                throw failure;
            }
        }

        void assertNeverStarted() {
            assertThat(container.isRunning()).isFalse();
            assertThat(container.isAutoStartup()).isFalse();
        }
    }
}
