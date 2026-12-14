package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import io.sentinelx.research.localasof.LocalEvidenceJournal;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.*;

class LocalSamplerEmissionTests {
    @TempDir Path temp;
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans={true,false})
    void actual_sampler_partial_and_whole_failure_are_distinct(boolean partial) throws Exception {
        UUID run=UUID.randomUUID(),tenant=UUID.randomUUID();
        var clock=Clock.fixed(Instant.parse("2026-09-01T10:00:10Z"),ZoneOffset.UTC);
        var epoch=new ProducerEvidence.Epoch("v","e");
        var source=new ProducerEvidence(new ProducerEvidence.Scope(run,tenant,"a".repeat(64),"b".repeat(64),"c".repeat(64),
            Map.of("SOURCE",epoch,"ACTOR",epoch,"ACCOUNT",epoch,"INSTANCE",epoch),Set.of(),
            Instant.parse("2026-09-01T10:00:00Z"),Instant.parse("2026-09-01T10:01:00Z")),
            new ProducerEvidenceJournal(temp.resolve("native"),32),clock);
        var facts=new LocalEvidenceJournal(temp.resolve("facts"),clock,new LocalEvidenceJournal.Binding("PRODUCER",
            run.toString(),tenant.toString(),"c".repeat(64),UUID.randomUUID().toString(),"w","c","nexus-hr",
            Map.of("SOURCE","v:e","ACTOR","v:e","ACCOUNT","v:e","INSTANCE","v:e")),64);
        source.observeLocal(facts);
        var unavailable=ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.UNKNOWN);
        var measurement=partial?new ResourceMeasurement(ResourceMeasurement.Metric.observed(0.25),unavailable,unavailable,
            unavailable,unavailable,unavailable,unavailable,unavailable,unavailable,unavailable,unavailable,unavailable):ResourceMeasurement.failed();
        var persistence=mock(SystemResourceTelemetryDurabilityService.class);when(persistence.persist(any())).thenReturn(true);
        var props=new SystemResourceTelemetryProperties(true,run,null,false,Duration.ofSeconds(10),"test",null,null,null,0,0);
        var sampler=new SystemResourceSampler(()->measurement,persistence,props,new SystemResourceSamplerEvidence(),clock,source);
        sampler.ready();sampler.sample();facts.seal();
        var mapper=new tools.jackson.databind.ObjectMapper();int partialRecords=0;
        try(var files=Files.list(temp.resolve("facts"))) {
            for(var p:files.toList())if(mapper.readTree(Files.readAllBytes(p)).path("kind").asText().equals("PARTIAL"))partialRecords++;
        }
        assertThat(partialRecords).isEqualTo(partial?1:0);
        // Neither body return nor PARTIAL is a complete scheduler witness.
        assertThat(Files.readString(temp.resolve("facts/seal.json"))).doesNotContain("sampler_support_complete");
    }
    @Test void evidence_cleanup_failure_cannot_replace_original_sampler_failure() throws Exception {
        UUID run=UUID.randomUUID(),tenant=UUID.randomUUID();
        var clock=Clock.fixed(Instant.parse("2026-09-01T10:00:10Z"),ZoneOffset.UTC);
        var epoch=new ProducerEvidence.Epoch("v","e");
        var source=new ProducerEvidence(new ProducerEvidence.Scope(run,tenant,"a".repeat(64),"b".repeat(64),"c".repeat(64),
            Map.of("SOURCE",epoch,"ACTOR",epoch,"ACCOUNT",epoch,"INSTANCE",epoch),Set.of(),
            Instant.parse("2026-09-01T10:00:00Z"),Instant.parse("2026-09-01T10:01:00Z")),
            new ProducerEvidenceJournal(temp.resolve("native"),10),clock);
        var facts=new LocalEvidenceJournal(temp.resolve("facts"),clock,new LocalEvidenceJournal.Binding("PRODUCER",
            run.toString(),tenant.toString(),"c".repeat(64),UUID.randomUUID().toString(),"w","c","nexus-hr",
            Map.of("SOURCE","v:e","ACTOR","v:e","ACCOUNT","v:e","INSTANCE","v:e")),1);
        source.observeLocal(facts);
        var props=new SystemResourceTelemetryProperties(true,run,null,false,Duration.ofSeconds(10),"test",null,null,null,0,0);
        var sampler=new SystemResourceSampler(ResourceMeasurement::failed,null,props,new SystemResourceSamplerEvidence(),clock,source);
        sampler.ready(); // consumes the one-row sidecar; next original transition fails closed.
        try {sampler.sample();fail("expected failure");}
        catch(IllegalStateException failure) {
            assertThat(failure).hasMessage("B1_SOURCE_OBSERVATION_UNAVAILABLE");
            assertThat(failure.getSuppressed()).hasSize(1);
            assertThat(failure.getSuppressed()[0]).hasMessage("LOCAL_JOURNAL_UNAVAILABLE");
        }
        assertThat(facts.available()).isFalse();
    }
}
