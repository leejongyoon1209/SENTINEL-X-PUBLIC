package io.sentinelx.collector.telemetry;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.kafka.config.KafkaListenerEndpointRegistry;
import org.springframework.stereotype.Component;

/** Explicit, local research lifecycle operation. Ordinary shutdown never seals a run. */
@Component
@ConditionalOnProperty(prefix = "sentinel.telemetry-v2.collector", name = "finalize-enabled",
        havingValue = "true")
public final class CollectionRunFinalizationRunner implements ApplicationRunner {
    private final DurableCollectionStore store;
    private final KafkaListenerEndpointRegistry listeners;
    private final ConfigurableApplicationContext context;

    public CollectionRunFinalizationRunner(DurableCollectionStore store,
            KafkaListenerEndpointRegistry listeners, ConfigurableApplicationContext context) {
        this.store = store;
        this.listeners = listeners;
        this.context = context;
    }

    @Override
    public void run(ApplicationArguments arguments) throws InterruptedException {
        CountDownLatch stopped = new CountDownLatch(1);
        listeners.stop(stopped::countDown);
        if (!stopped.await(10, TimeUnit.SECONDS))
            throw new CollectionIntegrityException("collector listener shutdown timed out");
        if (listeners.getListenerContainers().stream().anyMatch(container -> container.isRunning()))
            throw new CollectionIntegrityException("collector listener remains active");
        store.seal();
        store.verifySealedArtifacts();
        System.out.println("{\"collection_run_state\":\"SEALED\",\"integrity\":\"VERIFIED\"}");
        SpringApplication.exit(context, () -> 0);
    }
}
