package io.sentinelx.nexushr.auth.telemetry.v2.http;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class HttpTelemetryDurabilityService {
    private static final org.slf4j.Logger log=org.slf4j.LoggerFactory.getLogger(HttpTelemetryDurabilityService.class);
    private final HttpTelemetryProperties properties;
    private final HttpTelemetrySourceEventFactory factory;
    private final HttpTelemetryOutboxRepository repository;
    private final Clock clock;
    private final io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence;
    public HttpTelemetryDurabilityService(HttpTelemetryProperties properties,TelemetryV2Properties privacy,
            HttpTelemetrySourceEventFactory factory,HttpTelemetryOutboxRepository repository,Clock clock){
        this(properties,privacy,factory,repository,clock,new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence());
    }
    @org.springframework.beans.factory.annotation.Autowired
    public HttpTelemetryDurabilityService(HttpTelemetryProperties properties,TelemetryV2Properties privacy,
            HttpTelemetrySourceEventFactory factory,HttpTelemetryOutboxRepository repository,Clock clock,
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence){
        if(properties.enabled()&&!privacy.enabled())throw new IllegalArgumentException("HTTP publication requires the Dataset v2 privacy boundary");
        this.properties=properties;this.factory=factory;this.repository=repository;this.clock=clock;
        evidence.requireSeparateNormalRun(properties.collectionRunId());this.evidence=evidence;
    }
    @Transactional(propagation=Propagation.REQUIRES_NEW)
    public void recordIngress(RequestTelemetryContext context){
        if(!properties.enabled()||!evidence.allowSource(context))return;
        if(!evidence.httpIngress(context))return;
        repository.recordIngress(evidence.runFor(context,properties.collectionRunId()),context.requestId(),context.requestStartTime());
    }
    @Transactional(propagation=Propagation.REQUIRES_NEW)
    public UUID persistRequest(RequestTelemetryContext context,HttpTelemetryObservation observation){
        if(!properties.enabled()||!evidence.allowSource(context))return null;
        return persistOne(context,()->factory.request(context,observation),HttpTelemetryProperties.REQUEST_TOPIC);
    }
    @Transactional(propagation=Propagation.REQUIRES_NEW)
    public UUID persistResponse(RequestTelemetryContext context,HttpTelemetryObservation observation){
        if(!properties.enabled()||!evidence.allowSource(context))return null;
        return persistOne(context,()->factory.response(context,observation),HttpTelemetryProperties.RESPONSE_TOPIC);
    }
    @Transactional(propagation=Propagation.REQUIRES_NEW)
    public void recordTerminal(RequestTelemetryContext context,Instant terminalAt,UUID requestEventId,UUID responseEventId){
        if(!properties.enabled()||!evidence.allowTerminal(context))return;
        evidence.httpTerminal(context,terminalAt,requestEventId,responseEventId);
        repository.recordTerminal(evidence.runFor(context,properties.collectionRunId()),context.requestId(),context.requestStartTime(),terminalAt,requestEventId,responseEventId);
    }
    private UUID persistOne(RequestTelemetryContext context,java.util.function.Supplier<HttpTelemetrySourceEventFactory.CreatedEvent> supplier,String topic){
        String source=topic.equals(HttpTelemetryProperties.REQUEST_TOPIC)?"HTTP_REQUEST":"HTTP_RESPONSE";
        var witness=evidence.source(context,source,source);
        if(witness==null&&evidence.requiresWitness(context))return null;
        if(witness!=null)witness.transaction("OUTBOX_TX");
        UUID run=evidence.runFor(context,properties.collectionRunId());
        try{var event=supplier.get();io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.created(context,source,event.eventId(),event.payload());
            if(context.d1Selected()&&context.researchQuarantined()) {if(witness!=null)witness.loss("PERSISTENCE_FAILED");return null;}
            if(witness!=null)witness.created(event.eventId(),event.payload());
            if(context.d1Selected()&&!evidence.allowSource(context)) {if(witness!=null)witness.loss("PERSISTENCE_FAILED");return null;}
            repository.insert(event.eventId(),run,event.topic(),context.requestId(),event.payload(),clock.instant());io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.stored(context,source,event.eventId(),run);return event.eventId();}
        catch(RuntimeException exception){io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.failed(context);if(witness!=null)witness.loss("PERSISTENCE_FAILED");UUID id=UUID.randomUUID();try{repository.reject(id,run,topic,context.requestId(),clock.instant(),safeCategory(exception));}
            catch(RuntimeException evidenceFailure){log.error("Dataset v2 HTTP telemetry evidence unavailable category={} failureType={}",safeCategory(exception),evidenceFailure.getClass().getSimpleName());}return null;}
    }
    private static String safeCategory(RuntimeException exception){return exception instanceof IllegalStateException&&exception.getMessage()!=null&&exception.getMessage().startsWith("pseudonym epoch mismatch")?"PSEUDONYM_EPOCH_MISMATCH":"INVALID_SOURCE_EVENT";}
}
