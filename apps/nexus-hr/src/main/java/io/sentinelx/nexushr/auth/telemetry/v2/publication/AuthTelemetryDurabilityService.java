package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap;
import java.time.Clock;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthTelemetryDurabilityService {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(AuthTelemetryDurabilityService.class);
    private final AuthTelemetryPublicationProperties properties;
    private final AuthTelemetrySourceEventFactory factory;
    private final AuthTelemetryOutboxRepository repository;
    private final Clock clock;
    private final io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence;
    public AuthTelemetryDurabilityService(AuthTelemetryPublicationProperties properties,
            TelemetryV2Properties privacyProperties, AuthTelemetrySourceEventFactory factory,
            AuthTelemetryOutboxRepository repository, Clock clock) {
        this(properties, privacyProperties, factory, repository, clock,
                new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence());
    }

    @org.springframework.beans.factory.annotation.Autowired
    public AuthTelemetryDurabilityService(AuthTelemetryPublicationProperties properties,
            TelemetryV2Properties privacyProperties, AuthTelemetrySourceEventFactory factory,
            AuthTelemetryOutboxRepository repository, Clock clock,
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence) {
        if (properties.enabled() && !privacyProperties.enabled())
            throw new IllegalArgumentException("AUTH publication requires the Dataset v2 privacy boundary");
        this.properties=properties; this.factory=factory; this.repository=repository; this.clock=clock;
        evidence.requireSeparateNormalRun(properties.collectionRunId());
        this.evidence = evidence;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void independently(RequestTelemetryContext context, AuthTelemetryObservation observation) {
        persist(context, observation, SourceOpportunityTap.Receipt.NONE);
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void atomically(RequestTelemetryContext context, AuthTelemetryObservation observation) {
        persist(context, observation, SourceOpportunityTap.Receipt.NONE);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void independently(RequestTelemetryContext context, AuthTelemetryObservation observation,
            SourceOpportunityTap.Receipt opportunity) {
        persist(context, observation, opportunity);
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void atomically(RequestTelemetryContext context, AuthTelemetryObservation observation,
            SourceOpportunityTap.Receipt opportunity) {
        persist(context, observation, opportunity);
    }

    SourceOpportunityTap.Receipt opportunity(RequestTelemetryContext context) {
        return properties.enabled()?evidence.sourceOpportunity(context, SourceOpportunityTap.Source.AUTH, clock.instant())
                :SourceOpportunityTap.Receipt.NONE;
    }

    void unavailable(SourceOpportunityTap.Receipt receipt) {
        if (receipt != null) receipt.incomplete(SourceOpportunityTap.Outcome.FAILED, clock.instant());
    }

    private void persist(RequestTelemetryContext context, AuthTelemetryObservation observation,
            SourceOpportunityTap.Receipt opportunity) {
        if (!properties.enabled()) return;
        if (!evidence.allowSource(context)) return;
        var witness = evidence.source(context, "AUTH", observation.eventType());
        if (witness == null && evidence.requiresWitness(context)) return;
        if (witness != null) witness.transaction("OUTBOX_TX");
        UUID run = evidence.runFor(context, properties.collectionRunId());
        try {
            var event = factory.create(context, observation);
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.created(context,"AUTH",event.eventId(),event.payload());
            if (context.d1Selected() && context.researchQuarantined()) {
                if (witness != null) witness.loss("PERSISTENCE_FAILED");
                return;
            }
            if (witness != null) witness.created(event.eventId(), event.payload());
            if (context.d1Selected() && !evidence.allowSource(context)) {
                if (witness != null) witness.loss("PERSISTENCE_FAILED");
                return;
            }
            var snapshot = context.snapshot();
            String key = snapshot.requestId() == null ? event.eventId().toString() : snapshot.requestId();
            repository.insert(event.eventId(), run, properties.topic(), key,
                    event.payload(), clock.instant());
            opportunity.bound(clock.instant(), event.eventId(), event.payload());
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.stored(context,"AUTH",event.eventId(),run);
        } catch (RuntimeException exception) {
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.failed(context);
            if (witness != null) witness.loss("PERSISTENCE_FAILED");
            UUID rejectedId = UUID.randomUUID();
            try {
                repository.reject(rejectedId, run, properties.topic(), rejectedId.toString(),
                        clock.instant(), safeCategory(exception));
            } catch (RuntimeException evidenceFailure) {
                log.error("Dataset v2 AUTH telemetry evidence unavailable category={} failureType={}",
                        safeCategory(exception), evidenceFailure.getClass().getSimpleName());
            }
        }
    }

    private static String safeCategory(RuntimeException exception) {
        if (exception instanceof IllegalStateException && exception.getMessage() != null
                && exception.getMessage().startsWith("pseudonym epoch mismatch")) return "PSEUDONYM_EPOCH_MISMATCH";
        return "INVALID_SOURCE_EVENT";
    }
}
