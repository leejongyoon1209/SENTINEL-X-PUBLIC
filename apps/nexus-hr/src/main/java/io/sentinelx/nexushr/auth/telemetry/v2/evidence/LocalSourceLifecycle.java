package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import java.util.*;
import org.springframework.stereotype.Component;
import org.springframework.context.event.EventListener;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import jakarta.annotation.PreDestroy;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.AuthTelemetryPublicationProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.http.HttpTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.resource.SystemResourceTelemetryProperties;

/** Emits only if an explicitly admitted observer was attached. No Source activation. */
@Component
public final class LocalSourceLifecycle {
    private final ProducerEvidence evidence;
    private final Set<String> enabled=new LinkedHashSet<>();
    private volatile Runnable localReady;
    private boolean stopped;
    public synchronized void registerLocalReadyCallback(Runnable callback) {
        if(localReady!=null)throw new IllegalStateException("R2_LIFECYCLE_READY_REGISTRATION");
        localReady=Objects.requireNonNull(callback);
    }
    public LocalSourceLifecycle(ProducerEvidence evidence, AuthTelemetryPublicationProperties a,
            HttpTelemetryProperties h, ApplicationTelemetryProperties p, DatabaseTelemetryProperties d,
            SystemResourceTelemetryProperties r) {
        this.evidence=evidence;
        if(a.enabled())enabled.add("AUTH");
        if(h.enabled())enabled.addAll(List.of("HTTP_REQUEST","HTTP_RESPONSE"));
        if(p.enabled())enabled.add("APPLICATION");if(d.enabled())enabled.add("DATABASE");
        if(r.enabled())enabled.add("SYSTEM_RESOURCE");
    }
    @EventListener(ApplicationReadyEvent.class)
    public void ready(){for(String s:enabled)evidence.localLifecycle(s,true);if(localReady!=null)localReady.run();}
    @PreDestroy public synchronized void stopped(){
        if(stopped)return;
        stopped=true;
        for(String s:enabled)evidence.localLifecycle(s,false);
    }
}
