package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import io.sentinelx.nexushr.auth.telemetry.v2.*;
import java.nio.file.Path;
import java.time.*;
import java.util.*;

/** Synthetic in-process scope only, no authority issuance or production bootstrap. */
public final class ResearchRoutingFixture {
    public static final UUID RUN=UUID.fromString("11111111-1111-4111-8111-111111111111");
    public static final UUID NORMAL=UUID.fromString("99999999-9999-4999-8999-999999999999");
    public static final UUID TENANT=UUID.fromString("22222222-2222-4222-8222-222222222222");
    public static final Instant NOW=Instant.parse("2026-10-27T00:00:01Z");
    public static final Clock CLOCK=Clock.fixed(NOW,ZoneOffset.UTC);
    public static TelemetryV2Properties privacy() {
        var key=new TelemetryV2Properties.DomainKey("","test","epoch");
        return new TelemetryV2Properties(true,"test","boundary","nexus-hr",key,key,key,key);
    }
    public static RequestTelemetryContext context() {
        var c=new RequestTelemetryContext("1".repeat(32),RequestIdOrigin.APPLICATION_GENERATED,NOW,"nexus-hr");
        c.enrichTenant(TENANT);return c;
    }
    public static ProducerEvidence evidence(Path root,RequestTelemetryContext context) throws Exception {
        var epoch=new ProducerEvidence.Epoch("test","epoch");
        var scope=new ProducerEvidence.Scope(RUN,TENANT,"a".repeat(64),"b".repeat(64),"c".repeat(64),
                Map.of("SOURCE",epoch,"ACTOR",epoch,"ACCOUNT",epoch,"INSTANCE",epoch),Set.of(),NOW.minusSeconds(1),NOW.plusSeconds(30));
        var evidence=new ProducerEvidence(scope,new ProducerEvidenceJournal(root,128),CLOCK);
        evidence.enroll(context,scope,Map.of("AUTH:AUTHENTICATION_ATTEMPT","attempt-1"));return evidence;
    }
}
