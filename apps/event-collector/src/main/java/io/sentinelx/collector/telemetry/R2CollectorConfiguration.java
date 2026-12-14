package io.sentinelx.collector.telemetry;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.core.ConsumerFactory;
import org.springframework.kafka.core.DefaultKafkaConsumerFactory;

/** Explicit local composition only. Profile, opt-in and caller's policy pin are not runtime authority. */
@Configuration(proxyBeanMethods=false)
@Profile("r2-local-asof")
@ConditionalOnProperty(prefix="sentinel.telemetry-v2.collector.r2-local-asof",name="enabled",havingValue="true")
@EnableConfigurationProperties(R2CollectorConfiguration.Properties.class)
public class R2CollectorConfiguration {
    @ConfigurationProperties("sentinel.telemetry-v2.collector.r2-local-asof")
    public record Properties(boolean enabled, boolean policyAccepted, String policySha256,
            Path evidenceRoot, Path nativeRoot, Path initializationRoot, UUID tenantId, String scopeSha256,
            UUID bootId, String writerId, String clockId, String service,
            List<CollectorDeliveryLedger.Partition> partitions, Duration initializationTimeout,
            Duration minimumPollInterval, Instant pilotStart, boolean startListeners,
            int continuationSegments, Duration httpMinimumPollInterval, Duration systemResourceMinimumPollInterval) {
        public Properties(boolean enabled, boolean policyAccepted, String policySha256,
                Path evidenceRoot, Path nativeRoot, Path initializationRoot, UUID tenantId, String scopeSha256,
                UUID bootId, String writerId, String clockId, String service,
                List<CollectorDeliveryLedger.Partition> partitions, Duration initializationTimeout,
                Duration minimumPollInterval, Instant pilotStart, boolean startListeners,
                int continuationSegments, Duration httpMinimumPollInterval) {
            this(enabled,policyAccepted,policySha256,evidenceRoot,nativeRoot,initializationRoot,tenantId,scopeSha256,
                    bootId,writerId,clockId,service,partitions,initializationTimeout,minimumPollInterval,pilotStart,
                    startListeners,continuationSegments,httpMinimumPollInterval,null);
        }
        @org.springframework.boot.context.properties.bind.ConstructorBinding
        public Properties {
            if(!policyAccepted||policySha256==null||!policySha256.matches("[0-9a-f]{64}"))
                throw new IllegalArgumentException("R2_EXTERNAL_POLICY_PIN_REQUIRED");
            for(Path p:List.of(evidenceRoot,nativeRoot,initializationRoot))
                if(!p.isAbsolute()||!p.normalize().equals(p))throw new IllegalArgumentException("R2_ROOT");
            java.util.Objects.requireNonNull(tenantId);java.util.Objects.requireNonNull(bootId);
            if(scopeSha256==null||!scopeSha256.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("R2_SCOPE");
            for(String s:List.of(writerId,clockId,service))if(s.isBlank())throw new IllegalArgumentException("R2_IDENTITY");
            partitions=List.copyOf(partitions);
            if(partitions.isEmpty()||partitions.size()>64||new java.util.HashSet<>(partitions).size()!=partitions.size()
                    ||!partitions.stream().map(CollectorDeliveryLedger.Partition::topic).collect(java.util.stream.Collectors.toSet())
                        .equals(CollectionRunSpec.REQUIRED_TOPICS))throw new IllegalArgumentException("R2_PARTITIONS");
            if(initializationTimeout==null||initializationTimeout.isNegative()||initializationTimeout.isZero()
                    ||initializationTimeout.compareTo(Duration.ofSeconds(60))>0)throw new IllegalArgumentException("R2_INIT_TIMEOUT");
            if(!Duration.ofSeconds(10).equals(minimumPollInterval))
                throw new IllegalArgumentException("R2_MINIMUM_POLL_INTERVAL");
            if(continuationSegments==0)continuationSegments=1; // Current pilot / property absent.
            if(continuationSegments<1||continuationSegments>64)
                throw new IllegalArgumentException("R2_CONTINUATION_SEGMENTS");
            if(httpMinimumPollInterval==null)httpMinimumPollInterval=minimumPollInterval;
            if(!httpMinimumPollInterval.equals(minimumPollInterval)
                    &&(continuationSegments==1||!Duration.ofSeconds(1).equals(httpMinimumPollInterval)))
                throw new IllegalArgumentException("R2_HTTP_MINIMUM_POLL_INTERVAL");
            if(systemResourceMinimumPollInterval==null)systemResourceMinimumPollInterval=minimumPollInterval;
            if(!systemResourceMinimumPollInterval.equals(minimumPollInterval)
                    &&(continuationSegments==1||!Duration.ofSeconds(1).equals(systemResourceMinimumPollInterval)))
                throw new IllegalArgumentException("R2_SYSTEM_RESOURCE_MINIMUM_POLL_INTERVAL");
            if(pilotStart==null||!pilotStart.equals(pilotStart.truncatedTo(java.time.temporal.ChronoUnit.MINUTES)))
                throw new IllegalArgumentException("R2_PILOT_START");
        }
    }
    @Bean
    R2CollectorRuntime r2CollectorRuntime(Properties p,AuthCollectorProperties collector,CollectionRunSpec spec) throws java.io.IOException {
        if(!collector.enabled()||collector.finalizeEnabled())throw new IllegalArgumentException("R2_ACTIVE_COLLECTOR_REQUIRED");
        var roots=List.of(p.evidenceRoot(),p.nativeRoot(),p.initializationRoot(),collector.storageRoot().toAbsolutePath().normalize());
        for(int i=0;i<roots.size();i++)for(int j=i+1;j<roots.size();j++)
            if(roots.get(i).startsWith(roots.get(j))||roots.get(j).startsWith(roots.get(i)))
                throw new IllegalArgumentException("R2_OVERLAPPING_ROOTS");
        return new R2CollectorRuntime(spec,p,Clock.systemUTC());
    }
    @Bean
    @Primary
    CollectorDeliveryLedger r2CollectorDeliveryLedger(R2CollectorRuntime runtime) {return runtime.router;}

    @Bean
    org.springframework.context.ApplicationListener<org.springframework.context.event.ContextClosedEvent> r2Stop(
            R2CollectorRuntime runtime, org.springframework.kafka.config.KafkaListenerEndpointRegistry listeners,
            org.springframework.context.ApplicationContext context) {
        return event -> {
            if(event.getApplicationContext()==context)runtime.stopAndSeal(listeners);
        };
    }

    /** Existing Boot ConsumerFactory retains its transport/TLS config; only this profile wraps its consumers. */
    @Bean(name="kafkaListenerContainerFactory")
    @SuppressWarnings("unchecked")
    ConcurrentKafkaListenerContainerFactory<String,byte[]> r2KafkaListenerContainerFactory(
            ConsumerFactory<?,?> existing,R2CollectorRuntime runtime,Properties p) {
        if(!(existing instanceof DefaultKafkaConsumerFactory<?,?>)||existing.isAutoCommit())
            throw new IllegalArgumentException("R2_NON_AUTOCOMMIT_FACTORY_REQUIRED");
        var consumers=(ConsumerFactory<String,byte[]>)(ConsumerFactory<?,?>)existing;
        // The assignment callback/real generation contract is the pinned classic protocol.
        Object protocol=consumers.getConfigurationProperties().get("group.protocol");
        if(protocol!=null&&!protocol.toString().equalsIgnoreCase("classic"))
            throw new IllegalArgumentException("R2_CLASSIC_PROTOCOL_REQUIRED");
        Object max=consumers.getConfigurationProperties().get("max.poll.records");
        if(max==null||!"1".equals(max.toString()))
            throw new IllegalArgumentException("R2_MAX_POLL_RECORDS_REQUIRED");
        consumers.updateConfigs(java.util.Map.of("group.protocol","classic","enable.auto.commit",false));
        consumers.addPostProcessor(original -> LocalCollectorProbe.wrapR2(original,runtime));
        var factory=new ConcurrentKafkaListenerContainerFactory<String,byte[]>();
        factory.setConsumerFactory(consumers);factory.setConcurrency(1);factory.setBatchListener(false);
        factory.setAutoStartup(p.startListeners()); // false unless separately and explicitly supplied.
        var errors=new CollectorLedgerContainerPolicy.GuardedErrorHandler();
        CollectorLedgerContainerPolicy.prepare(factory.getContainerProperties(),errors);
        factory.setCommonErrorHandler(errors);
        factory.setContainerCustomizer(container -> CollectorLedgerContainerPolicy.requirePrepared(container.getContainerProperties(),errors));
        return factory;
    }
}
