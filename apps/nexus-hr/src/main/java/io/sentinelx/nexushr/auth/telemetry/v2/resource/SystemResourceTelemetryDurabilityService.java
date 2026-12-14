package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.Clock;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class SystemResourceTelemetryDurabilityService {
    private final SystemResourceTelemetryProperties properties;
    private final SystemResourceSourceEventFactory factory;
    private final SystemResourceTelemetryOutboxRepository repository;
    private final Clock clock;
    private final io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence;

    public SystemResourceTelemetryDurabilityService(SystemResourceTelemetryProperties properties,
            TelemetryV2Properties privacy, SystemResourceSourceEventFactory factory,
            SystemResourceTelemetryOutboxRepository repository, Clock clock) {
        this(properties,privacy,factory,repository,clock,new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence());
    }
    @org.springframework.beans.factory.annotation.Autowired
    public SystemResourceTelemetryDurabilityService(SystemResourceTelemetryProperties properties,
            TelemetryV2Properties privacy, SystemResourceSourceEventFactory factory,
            SystemResourceTelemetryOutboxRepository repository, Clock clock,
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence) {
        if (properties.enabled() && !privacy.enabled())
            throw new IllegalArgumentException("SYSTEM_RESOURCE publication requires the Dataset v2 privacy boundary");
        this.properties = properties; this.factory = factory; this.repository = repository; this.clock = clock;
        this.evidence=evidence;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean persist(SystemResourceObservation observation) {
        if (!properties.enabled()) return false;
        try {
            var created = factory.create(observation);
            evidence.localMaterial(properties.collectionRunId(),"SYSTEM_RESOURCE",created.payload());
            repository.insert(observation.eventId(), properties.collectionRunId(), created.partitionKey(),
                    created.payload(), clock.instant());
            return true;
        } catch (RuntimeException exception) {
            try {
                repository.reject(observation.eventId(), properties.collectionRunId(), observation.eventId().toString(),
                        clock.instant(), "INVALID_SOURCE_EVENT");
            } catch (RuntimeException ignored) {
                // Aggregate evidence records the persistence failure; no sensitive exception text is logged.
            }
            return false;
        }
    }
}
