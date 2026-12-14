package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Default cadence retained. Explicit local mode excludes this registration. */
@Component
@ConditionalOnProperty(prefix="nexus.telemetry-v2.system-resource-publication",name="enabled",havingValue="true")
@ConditionalOnProperty(prefix="nexus.telemetry-v2.system-resource-publication",name="local-evidence-scheduler",havingValue="false",matchIfMissing=true)
final class DefaultSystemResourceSchedule {
    private final SystemResourceSampler sampler;
    DefaultSystemResourceSchedule(SystemResourceSampler sampler){this.sampler=sampler;}
    @Scheduled(fixedDelayString="${nexus.telemetry-v2.system-resource-publication.sample-interval:PT10S}")
    void sample(){sampler.sample();}
}
