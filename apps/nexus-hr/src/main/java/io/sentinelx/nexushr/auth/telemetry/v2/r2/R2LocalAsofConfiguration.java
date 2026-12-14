package io.sentinelx.nexushr.auth.telemetry.v2.r2;

import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.OwnerD1RuntimeProvider;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.LocalSourceLifecycle;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence;
import io.sentinelx.nexushr.auth.telemetry.v2.http.HttpTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.AuthTelemetryPublicationProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.resource.R2LocalResourceConfiguration;
import io.sentinelx.nexushr.auth.telemetry.v2.resource.SystemResourceTelemetryProperties;
import io.sentinelx.research.localasof.LocalEvidenceJournal;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.TreeMap;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;

/** Composition only: no issuer, verifier, policy acceptance, Source enrollment or fallback. */
@Configuration(proxyBeanMethods = false)
@Profile("r2-local-asof")
@ConditionalOnProperty(prefix = "sentinel.research.r2.local-asof", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(R2LocalAsofProperties.class)
@Import(R2LocalResourceConfiguration.class)
public class R2LocalAsofConfiguration {
    @Bean
    LocalEvidenceJournal r2ProducerFacts(R2LocalAsofProperties settings,
            OwnerD1RuntimeProvider owner, ProducerEvidence producer, ObjectProvider<Clock> clocks,
            LocalSourceLifecycle lifecycle, Environment environment,
            TelemetryV2Properties telemetry, AuthTelemetryPublicationProperties auth,
            HttpTelemetryProperties http, ApplicationTelemetryProperties application,
            DatabaseTelemetryProperties database, SystemResourceTelemetryProperties resource) throws IOException {
        owner.revalidate();
        Clock clock = clocks.getIfAvailable(Clock::systemUTC);
        var scope = owner.scope();
        if (producer != owner.producer() || producer.uncertain())
            throw new IllegalStateException("R2_OWNER_PRODUCER_REQUIRED");
        if (!telemetry.enabled() || !auth.enabled() || !http.enabled() || !application.enabled()
                || !database.enabled() || !resource.enabled() || !auth.publisherEnabled()
                || !http.publisherEnabled() || !application.publisherEnabled()
                || !database.publisherEnabled() || !resource.publisherEnabled())
            throw new IllegalStateException("R2_SIX_SOURCE_CONFIGURATION_REQUIRED");
        // Existing D1 routes enrolled requests to its run; normal/background runs stay separate.
        for (var normal : new java.util.UUID[]{auth.collectionRunId(), http.collectionRunId(),
                application.collectionRunId(), database.collectionRunId()})
            producer.requireSeparateNormalRun(normal);
        if (!scope.runId().equals(resource.collectionRunId())
                || !Duration.ofSeconds(10).equals(resource.sampleInterval())
                || !environment.getProperty("nexus.telemetry-v2.system-resource-publication.local-evidence-scheduler",
                        Boolean.class, false))
            throw new IllegalStateException("R2_LOCAL_RESOURCE_CONFIGURATION_REQUIRED");
        Map<String, String> epochs = new TreeMap<>();
        var configured = Map.of("SOURCE", telemetry.source(), "ACTOR", telemetry.actor(),
                "ACCOUNT", telemetry.account(), "INSTANCE", telemetry.instance());
        for (var entry : scope.epochs().entrySet()) {
            var key = configured.get(entry.getKey());
            if (!entry.getValue().keyVersion().equals(key.version())
                    || !entry.getValue().keyEpoch().equals(key.epoch()))
                throw new IllegalStateException("R2_PRODUCER_EPOCH_MISMATCH");
            epochs.put(entry.getKey(), key.version() + ":" + key.epoch());
        }
        var binding = new LocalEvidenceJournal.Binding("PRODUCER", scope.runId().toString(),
                scope.tenantId().toString(), scope.scopeSha256(), settings.bootId().toString(),
                settings.writerId(), settings.clockId(), telemetry.serviceId(), epochs);
        if (environment.acceptsProfiles(org.springframework.core.env.Profiles.of("f2-local-lab")))
            owner.configureF2LocalPair(settings.pilotStart());
        else owner.configureLocalPilot(settings.pilotStart());
        // approved-policy-sha256 is a REQUIRED external Owner input, never calculated from
        // this configuration or inferred from sidecar bytes. No policy approval is issued here.
        var facts = new LocalEvidenceJournal(settings.producerFactsRoot(), clock, binding, settings.rowLimit());
        try {
            producer.observeLocal(facts);
            String socket = environment.getProperty("sentinel.research.r2.local-asof.opportunity-socket");
            if (socket != null) {
                producer.attachOpportunityTap(io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap
                        .connect(scope.runId(), java.nio.file.Path.of(socket)));
            }
        }
        catch (RuntimeException failure) { facts.fail(); throw failure; }
        // Existing LocalSourceLifecycle and factory/native-durable taps cover all six sources.
        // Sealing is explicit after Source quiescence, never inferred from bean destruction.
        return facts;
    }
}
