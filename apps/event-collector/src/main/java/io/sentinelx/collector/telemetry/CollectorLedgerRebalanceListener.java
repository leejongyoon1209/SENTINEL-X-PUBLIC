package io.sentinelx.collector.telemetry;

import java.util.Collection;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.common.TopicPartition;
import org.springframework.kafka.listener.ConsumerAwareRebalanceListener;

/** Dedicated composition callback; revocation is terminal, never a reusable ownership generation. */
public final class CollectorLedgerRebalanceListener implements ConsumerAwareRebalanceListener {
    private final CollectorDeliveryLedger ledger;
    public CollectorLedgerRebalanceListener(CollectorDeliveryLedger ledger) { this.ledger = ledger; }
    boolean belongsTo(CollectorDeliveryLedger candidate) { return ledger == candidate; }
    @Override public void onPartitionsRevokedBeforeCommit(Consumer<?, ?> consumer, Collection<TopicPartition> partitions) {
        try {
            for (var partition : partitions) ledger.revoke(new CollectorDeliveryLedger.Partition(partition.topic(), partition.partition()));
        } catch (RuntimeException failure) {
            try { ledger.callbackFailed(); } catch (RuntimeException secondary) { failure.addSuppressed(secondary); }
            throw failure;
        }
    }
    @Override public void onPartitionsLost(Consumer<?, ?> consumer, Collection<TopicPartition> partitions) {
        onPartitionsRevokedBeforeCommit(consumer, partitions);
    }
}
