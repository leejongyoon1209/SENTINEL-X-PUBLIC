package io.sentinelx.collector.telemetry;

import java.time.Clock;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.kafka.annotation.EnableKafka;
import tools.jackson.databind.ObjectMapper;

@Configuration(proxyBeanMethods=false)
@EnableConfigurationProperties(AuthCollectorProperties.class)
@EnableKafka
public class AuthCollectorConfiguration {
    @Bean
    @ConditionalOnProperty(prefix="sentinel.telemetry-v2.collector", name="enabled", havingValue="true")
    CollectionRunSpec collectionRunSpec(AuthCollectorProperties p) {
        return new CollectionRunSpec(p.collectionRunId(), p.schemaBundleSha256(), p.collectorRevision(), p.startedAt(),
                CollectionRunSpec.REQUIRED_TOPICS, Map.of(
                "source", new CollectionRunSpec.KeyEpoch(p.sourceKeyVersion(), p.sourceKeyEpoch()),
                "actor", new CollectionRunSpec.KeyEpoch(p.actorKeyVersion(), p.actorKeyEpoch()),
                "account", new CollectionRunSpec.KeyEpoch(p.accountKeyVersion(), p.accountKeyEpoch()),
                "instance", new CollectionRunSpec.KeyEpoch(p.instanceKeyVersion(), p.instanceKeyEpoch())));
    }
    @Bean
    @ConditionalOnProperty(prefix="sentinel.telemetry-v2.collector", name="enabled", havingValue="true")
    DurableCollectionStore durableCollectionStore(AuthCollectorProperties p, CollectionRunSpec spec,
            ObjectMapper mapper) {
        return p.finalizeEnabled()
                ? DurableCollectionStore.openForFinalization(p.storageRoot(), spec, mapper)
                : new DurableCollectionStore(p.storageRoot(), spec, mapper);
    }
    @Bean
    @ConditionalOnProperty(prefix="sentinel.telemetry-v2.collector", name="enabled", havingValue="true")
    TelemetryCollectorCore telemetryCollectorCore(ObjectMapper mapper, CollectionRunSpec spec,
            DurableCollectionStore store, org.springframework.beans.factory.ObjectProvider<R2CollectorRuntime> local) {
        var core=new TelemetryCollectorCore(mapper, Clock.systemUTC(), spec, store);
        local.ifAvailable(runtime -> runtime.attach(core));return core;
    }
    @Bean
    @ConditionalOnProperty(prefix="sentinel.telemetry-v2.collector", name="enabled", havingValue="true")
    OffsetEvidenceStore offsetEvidenceStore(AuthCollectorProperties p, ObjectMapper mapper,
            DurableCollectionStore store) {
        return new OffsetEvidenceStore(p.storageRoot(), p.collectionRunId(), mapper, store);
    }
}
