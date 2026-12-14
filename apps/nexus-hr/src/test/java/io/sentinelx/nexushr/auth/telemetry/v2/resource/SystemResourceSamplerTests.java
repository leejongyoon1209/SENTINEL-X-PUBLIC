package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class SystemResourceSamplerTests {
    @org.junit.jupiter.api.io.TempDir java.nio.file.Path temp;

    @Test void actualSamplerPersistsTimestampedFailureAndLifecycleInExistingJournal() throws Exception {
        var run = UUID.randomUUID();
        var epoch = new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence.Epoch("test", "epoch");
        var scope = new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence.Scope(
                run, UUID.randomUUID(), "a".repeat(64), "b".repeat(64), "c".repeat(64),
                java.util.Map.of("SOURCE", epoch, "ACTOR", epoch, "ACCOUNT", epoch, "INSTANCE", epoch),
                java.util.Set.of(), Instant.parse("2026-10-08T00:00:00Z"), Instant.parse("2026-10-08T00:01:00Z"));
        var journal = new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidenceJournal(temp.resolve("original"), 32);
        var clock = Clock.fixed(Instant.parse("2026-10-08T00:00:10Z"), ZoneOffset.UTC);
        var sourceEvidence = new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence(scope, journal, clock);
        var durability = mock(SystemResourceTelemetryDurabilityService.class);
        when(durability.persist(any())).thenReturn(false);
        var properties = new SystemResourceTelemetryProperties(true, run, null, false, Duration.ofSeconds(10), "test", null, null, null, 0, 0);
        var sampler = new SystemResourceSampler(ResourceMeasurement::failed, durability, properties,
                new SystemResourceSamplerEvidence(), clock, sourceEvidence);
        sampler.ready(); sampler.sample(); sampler.stop();
        var rows = new java.util.ArrayList<tools.jackson.databind.JsonNode>();
        try (var files = java.nio.file.Files.list(temp.resolve("original"))) {
            for (var path : files.sorted().toList()) rows.add(new tools.jackson.databind.ObjectMapper().readTree(java.nio.file.Files.readString(path)));
        }
        assertThat(rows.stream().map(row -> row.path("transition").asText()).toList()).containsExactly(
                "ACTIVATED", "SAMPLE_ATTEMPT", "OBSERVATION", "PERSISTENCE_FAILED", "COLLECTION_FAILED", "DEACTIVATED");
        assertThat(rows.get(2).path("event_id").asText()).isEqualTo(rows.get(3).path("event_id").asText());
        assertThat(rows.get(2).path("ingest_time").isNull()).isTrue();
        verify(durability).persist(any());
    }

    @Test void providerFailureCreatesOneFailedObservationWithoutCrashing() {
        var provider = mock(ResourceMeasurementProvider.class);
        when(provider.measure()).thenThrow(new IllegalStateException("synthetic"));
        var durability = mock(SystemResourceTelemetryDurabilityService.class);
        when(durability.persist(any())).thenReturn(true);
        var evidence = new SystemResourceSamplerEvidence();
        var sampler = sampler(provider, durability, evidence);
        sampler.ready(); sampler.sample();
        var capture = org.mockito.ArgumentCaptor.forClass(SystemResourceObservation.class);
        verify(durability).persist(capture.capture());
        assertThat(capture.getValue().availability()).isEqualTo("FAILED_COLLECTION");
        assertThat(evidence.snapshot().failedObservations()).isEqualTo(1);
    }

    @Test void failedSecondaryJournalDoesNotReplaceOriginalPersistenceException() {
        var failure = new IllegalStateException("SYNTHETIC_PRIMARY");
        var secondary = new IllegalStateException("SYNTHETIC_SECONDARY");
        var durability = mock(SystemResourceTelemetryDurabilityService.class);
        when(durability.persist(any())).thenThrow(failure);
        var source = mock(io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence.class);
        doThrow(secondary).when(source).sourceObservation(eq("SYSTEM_RESOURCE"), eq("SERVICE"),
                eq("PERSISTENCE_FAILED"), any(), any(), isNull());
        var properties = new SystemResourceTelemetryProperties(true, UUID.randomUUID(), null, false,
                Duration.ofSeconds(10), "test", null, null, null, 0, 0);
        var sampler = new SystemResourceSampler(ResourceMeasurement::failed, durability, properties,
                new SystemResourceSamplerEvidence(), Clock.fixed(Instant.parse("2026-10-08T00:00:10Z"), ZoneOffset.UTC), source);
        sampler.ready();
        org.assertj.core.api.Assertions.assertThatThrownBy(sampler::sample).isSameAs(failure);
        assertThat(failure.getSuppressed()).containsExactly(secondary);
    }

    @Test void concurrentTickIsPreventedRatherThanOverlapped() throws Exception {
        var entered = new CountDownLatch(1); var release = new CountDownLatch(1);
        ResourceMeasurementProvider provider = () -> {
            entered.countDown();
            try { release.await(); } catch (InterruptedException exception) { Thread.currentThread().interrupt(); }
            return ResourceMeasurement.failed();
        };
        var durability = mock(SystemResourceTelemetryDurabilityService.class);
        when(durability.persist(any())).thenReturn(true);
        var evidence = new SystemResourceSamplerEvidence();
        var sampler = sampler(provider, durability, evidence); sampler.ready();
        try (var executor = Executors.newSingleThreadExecutor()) {
            var first = executor.submit(sampler::sample); entered.await(); sampler.sample(); release.countDown(); first.get();
        }
        assertThat(evidence.snapshot().overlapPrevented()).isEqualTo(1);
        verify(durability, times(1)).persist(any());
    }

    @Test void partialAvailabilityPreservesObservedValuesAndCountsPartial() {
        var observed = ResourceMeasurement.Metric.<Long>observed(1L);
        var missing = ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.NOT_INSTRUMENTED);
        var notApplicable = ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.NOT_APPLICABLE);
        ResourceMeasurementProvider provider = () -> new ResourceMeasurement(
                ResourceMeasurement.Metric.observed(0.0), observed, ResourceMeasurement.Metric.observed(10L),
                missing, missing, missing, observed, ResourceMeasurement.Metric.observed(10L),
                ResourceMeasurement.Metric.observed(0L), notApplicable, notApplicable, missing);
        var durability = mock(SystemResourceTelemetryDurabilityService.class);
        when(durability.persist(any())).thenReturn(true);
        var evidence = new SystemResourceSamplerEvidence();
        var sampler = sampler(provider, durability, evidence); sampler.ready(); sampler.sample();
        assertThat(evidence.snapshot().partialObservations()).isEqualTo(1);
        assertThat(evidence.snapshot().failedObservations()).isZero();
    }

    @Test void eventTimeUsesTerminalObservationClock() {
        var now = new AtomicReference<>(Instant.parse("2026-10-08T00:00:00Z"));
        Clock clock = new Clock() {
            @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(java.time.ZoneId zone) { return this; }
            @Override public Instant instant() { return now.get(); }
        };
        ResourceMeasurementProvider provider = () -> {
            now.set(Instant.parse("2026-10-08T00:00:03Z"));
            return ResourceMeasurement.failed();
        };
        var durability = mock(SystemResourceTelemetryDurabilityService.class);
        when(durability.persist(any())).thenReturn(true);
        var evidence = new SystemResourceSamplerEvidence();
        var properties = new SystemResourceTelemetryProperties(true, UUID.randomUUID(), null, false,
                Duration.ofSeconds(10), "test-instance", null, null, null, 0, 0);
        var sampler = new SystemResourceSampler(provider, durability, properties, evidence, clock);
        sampler.ready(); sampler.sample();
        var capture = org.mockito.ArgumentCaptor.forClass(SystemResourceObservation.class);
        verify(durability).persist(capture.capture());
        assertThat(capture.getValue().sampleEnd()).isEqualTo(Instant.parse("2026-10-08T00:00:03Z"));
        assertThat(capture.getValue().sampleStart()).isEqualTo(Instant.parse("2026-10-07T23:59:53Z"));
    }

    private static SystemResourceSampler sampler(ResourceMeasurementProvider provider,
            SystemResourceTelemetryDurabilityService durability, SystemResourceSamplerEvidence evidence) {
        var properties = new SystemResourceTelemetryProperties(true, UUID.randomUUID(), null, false,
                Duration.ofSeconds(10), "test-instance", null, null, null, 0, 0);
        return new SystemResourceSampler(provider, durability, properties, evidence,
                Clock.fixed(Instant.parse("2026-10-08T00:00:10Z"), ZoneOffset.UTC));
    }
}
