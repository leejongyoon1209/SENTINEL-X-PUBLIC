package io.sentinelx.nexushr.auth.telemetry.v2.database;

import java.time.Clock;import java.util.UUID;import org.springframework.stereotype.Service;import org.springframework.transaction.annotation.Transactional;
@Service public class DatabaseTelemetryOutboxAttemptService{
    private final DatabaseTelemetryOutboxRepository repository;private final DatabaseTelemetryOutboxTransport transport;private final DatabaseTelemetryProperties properties;private final Clock clock;
    private final io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence;
    public DatabaseTelemetryOutboxAttemptService(DatabaseTelemetryOutboxRepository repository,DatabaseTelemetryOutboxTransport transport,DatabaseTelemetryProperties properties,Clock clock){this(repository,transport,properties,clock,new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence());}
    @org.springframework.beans.factory.annotation.Autowired
    public DatabaseTelemetryOutboxAttemptService(DatabaseTelemetryOutboxRepository repository,DatabaseTelemetryOutboxTransport transport,DatabaseTelemetryProperties properties,Clock clock,io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence){this.repository=repository;this.transport=transport;this.properties=properties;this.clock=clock;this.evidence=evidence;}
    @Transactional public void publish(UUID id){try(var ignored=DatabaseTelemetrySuppression.open()){repository.lock(id).ifPresent(event->{try(var publication=evidence.beginSourcePublication(event.runId(),"DATABASE",event.eventId())){var at=clock.instant();try{transport.publish(event);publication.returned();}catch(RuntimeException exception){int attempt=event.attemptCount()+1;repository.failed(id,at,at.plus(properties.retryDelay()),attempt>=properties.maxAttempts());return;}repository.published(id,at);}});}}
}
