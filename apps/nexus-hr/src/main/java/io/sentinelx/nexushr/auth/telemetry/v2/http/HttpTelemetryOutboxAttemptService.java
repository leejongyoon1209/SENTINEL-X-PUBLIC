package io.sentinelx.nexushr.auth.telemetry.v2.http;

import java.time.Clock;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class HttpTelemetryOutboxAttemptService {
    private final HttpTelemetryOutboxRepository repository;private final HttpTelemetryOutboxTransport transport;
    private final HttpTelemetryProperties properties;private final Clock clock;
    private final io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence;
    public HttpTelemetryOutboxAttemptService(HttpTelemetryOutboxRepository repository,HttpTelemetryOutboxTransport transport,HttpTelemetryProperties properties,Clock clock){
        this(repository,transport,properties,clock,new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence());
    }
    @org.springframework.beans.factory.annotation.Autowired
    public HttpTelemetryOutboxAttemptService(HttpTelemetryOutboxRepository repository,HttpTelemetryOutboxTransport transport,HttpTelemetryProperties properties,Clock clock,
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence){
        this.repository=repository;this.transport=transport;this.properties=properties;this.clock=clock;
        evidence.requireSeparateNormalRun(properties.collectionRunId());this.evidence=evidence;
    }
    @Transactional public void publish(UUID id){repository.lock(id).ifPresent(event->{
        if(!evidence.allowPublication(event.runId()))return;
        String source=event.topic().equals(HttpTelemetryProperties.REQUEST_TOPIC)?"HTTP_REQUEST":"HTTP_RESPONSE";
        var witness=evidence.publication(event.runId(),source,id);
        if(witness==null&&evidence.requiresWitness(event.runId()))return;
        if(witness!=null)witness.transaction("SEND_TX");
        var at=clock.instant();try{
        transport.publish(event);
        if(witness!=null)witness.outcome("ACK");
    }catch(RuntimeException exception){
        if(witness!=null)witness.outcome("UNKNOWN");
        int attempt=event.attemptCount()+1;repository.failed(id,at,at.plus(properties.retryDelay()),attempt>=properties.maxAttempts());
        if(witness!=null&&attempt>=properties.maxAttempts())witness.exhausted();return;}
        // A post-ack update failure rolls this transaction back. The exact stored event is retried.
        repository.published(id,at);
    });}
}
