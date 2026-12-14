package io.sentinelx.collector.telemetry;

import org.springframework.kafka.listener.ContainerProperties;
import org.springframework.kafka.listener.DefaultErrorHandler;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.listener.AbstractMessageListenerContainer;
import org.springframework.kafka.listener.MessageListenerContainer;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.springframework.util.backoff.FixedBackOff;

/** Dedicated offline-tested preparation only. No bean/factory/configuration activation. */
public final class CollectorLedgerContainerPolicy {
    private CollectorLedgerContainerPolicy() {}
    public static final class GuardedErrorHandler extends DefaultErrorHandler {
        private final CollectorDeliveryLedger ledger;
        public GuardedErrorHandler() { this(null); }
        private GuardedErrorHandler(CollectorDeliveryLedger ledger) {
            super((record, failure) -> { throw new CollectionIntegrityException("C1_RECOVERY_FORBIDDEN"); },
                    new FixedBackOff(0L, 0L));
            this.ledger = ledger;
        }
        public boolean commitRecoveryEnabled() { return isCommitRecovered(); }
        private void refuse(Exception failure) {
            if (ledger != null) {
                try { ledger.callbackFailed(); }
                catch (RuntimeException evidenceFailure) { failure.addSuppressed(evidenceFailure); }
            }
            throw new CollectionIntegrityException("C1_ERROR_HANDLER_FAILED_CLOSED", failure);
        }
        @Override public boolean handleOne(Exception failure, ConsumerRecord<?, ?> record,
                Consumer<?, ?> consumer, MessageListenerContainer container) {
            refuse(failure); return false;
        }
        @Override public void handleRemaining(Exception failure, java.util.List<ConsumerRecord<?, ?>> records,
                Consumer<?, ?> consumer, MessageListenerContainer container) { refuse(failure); }
        @Override public void handleOtherException(Exception failure, Consumer<?, ?> consumer,
                MessageListenerContainer container, boolean batch) { refuse(failure); }
        @Override public void handleBatch(Exception failure, ConsumerRecords<?, ?> records, Consumer<?, ?> consumer,
                MessageListenerContainer container, Runnable invokeListener) { refuse(failure); }
        @Override public <K,V> ConsumerRecords<K,V> handleBatchAndReturnRemaining(Exception failure,
                ConsumerRecords<?, ?> records, Consumer<?, ?> consumer, MessageListenerContainer container,
                Runnable invokeListener) { refuse(failure); return ConsumerRecords.empty(); }
    }
    /** Only called by injected offline composition, never registered through public configuration. */
    public static void prepareFactory(ConcurrentKafkaListenerContainerFactory<String, byte[]> factory,
            CollectorDeliveryLedger ledger, CollectionRunSpec spec) {
        ledger.bindDedicated(spec);
        prepareFactory(factory, ledger);
    }
    public static void prepareFactory(ConcurrentKafkaListenerContainerFactory<String, byte[]> factory,
            CollectorDeliveryLedger ledger) {
        ledger.requireDedicatedScope();
        if (factory.getConsumerFactory() == null || factory.getConsumerFactory().isAutoCommit())
            throw new CollectionIntegrityException("C1_AUTO_COMMIT_FORBIDDEN");
        var errors = new GuardedErrorHandler(ledger);
        prepare(factory.getContainerProperties(), errors);
        factory.setAutoStartup(false);
        factory.setBatchListener(false);
        factory.setCommonErrorHandler(errors);
        factory.getContainerProperties().setConsumerRebalanceListener(new CollectorLedgerRebalanceListener(ledger));
        factory.setContainerCustomizer(container -> requirePrepared(container, ledger));
    }
    public static void requirePrepared(AbstractMessageListenerContainer<?, ?> container, CollectorDeliveryLedger ledger) {
        if (!(container.getCommonErrorHandler() instanceof GuardedErrorHandler errors) || errors.ledger != ledger
                || !(container.getContainerProperties().getConsumerRebalanceListener()
                    instanceof CollectorLedgerRebalanceListener listener) || !listener.belongsTo(ledger)
                || container.isAutoStartup()) throw new CollectionIntegrityException("C1_FACTORY_WIRING_UNPREPARED");
        requirePrepared(container.getContainerProperties(), errors);
    }
    public static void prepare(ContainerProperties container, GuardedErrorHandler errors) {
        container.setAckMode(ContainerProperties.AckMode.MANUAL_IMMEDIATE);
        container.setAsyncAcks(false);
        container.setSyncCommits(true);
        container.setAssignmentCommitOption(ContainerProperties.AssignmentCommitOption.NEVER);
        errors.setAckAfterHandle(false);
        errors.setCommitRecovered(false);
    }
    public static void requirePrepared(ContainerProperties container, GuardedErrorHandler errors) {
        if (container.getAckMode() != ContainerProperties.AckMode.MANUAL_IMMEDIATE || container.isAsyncAcks()
                || !container.isSyncCommits()
                || container.getAssignmentCommitOption() != ContainerProperties.AssignmentCommitOption.NEVER
                || container.getTransactionManager() != null || container.getKafkaAwareTransactionManager() != null
                || Boolean.parseBoolean(String.valueOf(container.getKafkaConsumerProperties().get("enable.auto.commit")))
                || errors.isAckAfterHandle() || errors.commitRecoveryEnabled())
            throw new CollectionIntegrityException("B2_CONTAINER_POLICY_UNPREPARED");
    }
}
