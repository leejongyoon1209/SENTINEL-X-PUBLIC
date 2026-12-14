package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.actuate.info.InfoContributor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;

/** No activation defaults or issuance. Explicit owner deployment must pin every input. */
@Configuration(proxyBeanMethods=false)
@ConditionalOnProperty(name="sentinel.research.d1.enabled",havingValue="true")
public class OwnerD1RuntimeConfiguration {
    @Bean(destroyMethod="close")
    OwnerD1RuntimeProvider ownerD1RuntimeProvider(
            @Value("${sentinel.research.d1.policy-path}") String path,
            @Value("${sentinel.research.d1.policy-sha256}") String pin,
            org.springframework.beans.factory.ObjectProvider<Clock> clocks) throws IOException {
        return new OwnerD1RuntimeProvider(Path.of(path),pin,clocks.getIfAvailable(Clock::systemUTC));
    }
    @Bean @Primary
    ProducerEvidence ownerProducerEvidence(OwnerD1RuntimeProvider provider) { return provider.producer(); }
    @Bean @Primary
    IngressEvidence ownerIngressEvidence(OwnerD1RuntimeProvider provider) { return provider.ingress(); }
    @Bean
    InfoContributor ownerD1Info(OwnerD1RuntimeProvider provider) {
        return builder->builder.withDetail("f1SourceEnrollment",provider.status());
    }
    @Bean
    OwnerD1StatusPublisher ownerD1Status(OwnerD1RuntimeProvider provider,
            org.springframework.beans.factory.ObjectProvider<ScopedPublicationStatus> sources,
            org.springframework.beans.factory.ObjectProvider<Clock> clocks) throws IOException {
        return new OwnerD1StatusPublisher(provider,sources.orderedStream().toList(),provider.root(),
                clocks.getIfAvailable(Clock::systemUTC),provider.journalLimit());
    }
}
