package io.sentinelx.nexushr.auth.telemetry.v2;

import java.time.Clock;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class RequestTelemetryContextFactory {
    private final Clock clock;
    private final TelemetryV2Properties properties;
    private final TelemetryPseudonymizer pseudonymizer;

    public RequestTelemetryContextFactory(
            Clock clock, TelemetryV2Properties properties, TelemetryPseudonymizer pseudonymizer) {
        this.clock = clock;
        this.properties = properties;
        this.pseudonymizer = pseudonymizer;
    }

    public RequestTelemetryContext create(
            String requestId, RequestIdOrigin origin, Optional<String> canonicalSourceAddress) {
        RequestTelemetryContext context =
                new RequestTelemetryContext(requestId, origin, clock.instant(), properties.serviceId());
        if (canonicalSourceAddress.isEmpty()) {
            context.markUnavailable("source_id", "INVALID_SOURCE_ADDRESS");
        } else {
            Optional<PseudonymIdentifier> source;
            try {
                source = pseudonymizer.source(canonicalSourceAddress.get());
            } catch (RuntimeException exception) {
                context.markUnavailable("source_id", "PSEUDONYMIZATION_FAILED");
                return context;
            }
            if (source.isPresent()) context.enrichSource(source.get());
            else context.markUnavailable("source_id", "PSEUDONYMIZATION_DISABLED");
        }
        return context;
    }
}
