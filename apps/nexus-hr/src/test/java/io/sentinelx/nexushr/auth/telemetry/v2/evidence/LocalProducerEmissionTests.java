package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import io.sentinelx.research.localasof.LocalEvidenceJournal;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.*;

class LocalProducerEmissionTests {
    @TempDir Path temp;
    @Test void actual_auth_durability_factory_emits_original_material_without_changing_B1() throws Exception {
        var scope=ProducerEvidenceTests.scope();var clock=Clock.fixed(Instant.parse("2026-10-15T00:00:02Z"),ZoneOffset.UTC);
        var nativeJournal=new ProducerEvidenceJournal(temp.resolve("native"),64);
        var evidence=new ProducerEvidence(scope,nativeJournal,clock);
        var epoch=new HashMap<String,String>();scope.epochs().forEach((k,v)->epoch.put(k,v.keyVersion()+":"+v.keyEpoch()));
        var facts=new LocalEvidenceJournal(temp.resolve("facts"),clock,new LocalEvidenceJournal.Binding("PRODUCER",
            scope.runId().toString(),scope.tenantId().toString(),scope.scopeSha256(),
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","writer","clock","nexus-hr",epoch),64);
        evidence.observeLocal(facts);var context=ProducerEvidenceTests.context(scope.tenantId());
        evidence.enroll(context,scope,Map.of("AUTH:AUTHENTICATION_ATTEMPT","attempt"));
        var key=new TelemetryV2Properties.DomainKey("","synthetic-v1","synthetic-epoch");
        var privacy=new TelemetryV2Properties(true,"test","ingress","nexus-hr",key,key,key,key);
        var properties=new AuthTelemetryPublicationProperties(true,UUID.fromString("99999999-9999-4999-8999-999999999999"),
            "sentinel.telemetry.v2.auth",false,Duration.ofSeconds(1),Duration.ofSeconds(1),1,1);
        var repo=mock(AuthTelemetryOutboxRepository.class);
        var service=new AuthTelemetryDurabilityService(properties,privacy,new AuthTelemetrySourceEventFactory(
            new tools.jackson.databind.ObjectMapper(),clock,privacy),repo,clock,evidence);
        service.atomically(context,AuthTelemetryObservation.attempt());
        facts.seal();
        var mapper=new tools.jackson.databind.ObjectMapper();boolean material=false;
        try(var files=Files.list(temp.resolve("facts"))) {
            for(var p:files.toList())material|=mapper.readTree(Files.readAllBytes(p)).path("kind").asText().equals("MATERIAL");
        }
        assertThat(material).isTrue();
        assertThat(Files.readString(temp.resolve("native/000001.json"))).contains("f1-b1-producer-journal-v1").doesNotContain("local-native");
    }
}
