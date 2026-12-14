package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymDomain;
import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryPseudonymizer;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.ObjectMapper;

class SystemResourceSourceEventFactoryTests {
    private static final String INSTANCE = "e".repeat(64);
    private final ObjectMapper mapper = new ObjectMapper();
    private final TelemetryPseudonymizer pseudonymizer = mock(TelemetryPseudonymizer.class);
    private final TelemetryV2Properties telemetry = new TelemetryV2Properties(true, "test", "boundary",
            "nexus-hr", domain("source-v2"), domain("actor-v2"), domain("account-v2"), domain("instance-v2"));
    private final SystemResourceTelemetryProperties properties = new SystemResourceTelemetryProperties(true,
            UUID.randomUUID(), null, false, Duration.ofSeconds(10), "RAW_HOSTNAME_SENTINEL", null,
            null, null, 0, 0);

    @Test void emitsBoundedMetricsAndNoRequestOrRawInstanceIdentity() throws Exception {
        when(pseudonymizer.instance("RAW_HOSTNAME_SENTINEL")).thenReturn(Optional.of(
                new PseudonymIdentifier(PseudonymDomain.INSTANCE, INSTANCE, "instance-v2", "epoch")));
        var observed = ResourceMeasurement.Metric.<Long>observed(2L);
        var unavailable = ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.NOT_INSTRUMENTED);
        var notApplicable = ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.NOT_APPLICABLE);
        var measurement = new ResourceMeasurement(ResourceMeasurement.Metric.observed(0.0),
                ResourceMeasurement.Metric.observed(1024L), ResourceMeasurement.Metric.observed(4096L),
                unavailable, unavailable, unavailable, observed, ResourceMeasurement.Metric.observed(10L),
                ResourceMeasurement.Metric.observed(0L), notApplicable, notApplicable, unavailable);
        var observation = new SystemResourceObservation(UUID.randomUUID(),
                Instant.parse("2026-10-08T00:00:00Z"), Instant.parse("2026-10-08T00:00:10Z"),
                "OBSERVED", measurement);
        String payload = factory().create(observation).payload();
        var json = mapper.readTree(payload);
        assertThat(json.path("event_time").asText()).isEqualTo("2026-10-08T00:00:10.000000Z");
        assertThat(json.at("/payload/metrics/cpu_ratio").asText()).isEqualTo("0.000000000");
        assertThat(json.at("/payload/metric_availability/active_requests").asText())
                .isEqualTo("NOT_INSTRUMENTED");
        assertThat(json.at("/correlation/request_id").isNull()).isTrue();
        assertThat(json.at("/correlation/actor_id").isNull()).isTrue();
        assertThat(json.at("/correlation/instance_id").asText()).isEqualTo(INSTANCE);
        assertThat(payload).doesNotContain("RAW_HOSTNAME_SENTINEL", "PID", "command", "environment");
    }

    @ParameterizedTest
    @ValueSource(doubles = {Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, -0.1, 1.1})
    void invalidFloatingPointCannotBecomeAResourceValue(double invalid) {
        when(pseudonymizer.instance("RAW_HOSTNAME_SENTINEL")).thenReturn(Optional.of(
                new PseudonymIdentifier(PseudonymDomain.INSTANCE, INSTANCE, "instance-v2", "epoch")));
        var failed = ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.FAILED_COLLECTION);
        var measurement = new ResourceMeasurement(ResourceMeasurement.Metric.observed(invalid),
                failed, failed, failed, failed, failed, failed, failed, failed, failed, failed, failed);
        var observation = new SystemResourceObservation(UUID.randomUUID(), Instant.EPOCH,
                Instant.EPOCH.plusSeconds(10), "FAILED_COLLECTION", measurement);
        assertThatThrownBy(() -> factory().create(observation)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test void impossibleCapacityAndMixedGroupAvailabilityFailClosed() {
        when(pseudonymizer.instance("RAW_HOSTNAME_SENTINEL")).thenReturn(Optional.of(
                new PseudonymIdentifier(PseudonymDomain.INSTANCE, INSTANCE, "instance-v2", "epoch")));
        var failed = ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.FAILED_COLLECTION);
        var observed = ResourceMeasurement.Metric.<Long>observed(1L);
        var measurement = new ResourceMeasurement(ResourceMeasurement.Metric.observed(0.5),
                ResourceMeasurement.Metric.observed(2L), ResourceMeasurement.Metric.observed(1L),
                failed, failed, failed, observed, ResourceMeasurement.Metric.observed(10L), observed,
                failed, failed, failed);
        var observation = new SystemResourceObservation(UUID.randomUUID(), Instant.EPOCH,
                Instant.EPOCH.plusSeconds(10), "OBSERVED", measurement);
        assertThatThrownBy(() -> factory().create(observation)).isInstanceOf(IllegalArgumentException.class);
    }

    private SystemResourceSourceEventFactory factory() {
        return new SystemResourceSourceEventFactory(mapper, pseudonymizer, telemetry, properties);
    }
    private static TelemetryV2Properties.DomainKey domain(String version) {
        return new TelemetryV2Properties.DomainKey("", version, "epoch");
    }
}
