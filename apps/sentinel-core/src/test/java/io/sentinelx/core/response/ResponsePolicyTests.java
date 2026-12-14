package io.sentinelx.core.response;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ResponsePolicyTests {
    private static final UUID EVENT=UUID.fromString("10000000-0000-0000-0000-000000000001");
    private static final UUID CAMPAIGN=UUID.fromString("20000000-0000-0000-0000-000000000001");
    private static final UUID TENANT=UUID.fromString("40000000-0000-0000-0000-000000000001");
    private static final Instant NOW=Instant.parse("2026-08-10T10:00:00Z");
    private final ResponseProperties properties=new ResponseProperties(true,50,List.of("127.0.0.1"),
            "sentinel.campaigns","sentinel.response.commands","sentinel.response.results","policy","results",
            Duration.ofSeconds(10),50,5,60,300,1,60,900);
    private final ResponsePolicy policy=new ResponsePolicy(properties);

    @Test void mediumIsPersistableAlertOnlyWithoutCommands(){
        var result=policy.decide(snapshot(40,"CREDENTIAL_ATTACK",List.of("192.0.2.1")),NOW);
        assertThat(result.action()).isEqualTo(ResponseAction.ALERT_ONLY);
        assertThat(result.reasons()).containsExactly(ResponseReason.MEDIUM_RISK_ALERT_ONLY);
        assertThat(result.targets()).isEmpty();
    }
    @Test void highUsesTemporaryDefaults(){
        var result=policy.decide(snapshot(50,"CREDENTIAL_ATTACK",List.of("192.0.2.1")),NOW);
        var command=ResponseCommand.from(result,"192.0.2.1",properties);
        assertThat(result.action()).isEqualTo(ResponseAction.TEMPORARY_RATE_LIMIT);
        assertThat(command.limit()).isEqualTo(5);assertThat(command.windowSeconds()).isEqualTo(60);assertThat(command.ttlSeconds()).isEqualTo(300);
    }
    @Test void criticalFansOutInDeterministicOrder(){
        var result=policy.decide(snapshot(75,"CREDENTIAL_ATTACK",List.of("192.0.2.2","192.0.2.1","192.0.2.2")),NOW);
        assertThat(result.action()).isEqualTo(ResponseAction.STRICT_RATE_LIMIT);
        assertThat(result.targets()).containsExactly("192.0.2.1","192.0.2.2");
    }
    @Test void compromiseStageOverridesHighToStrict(){
        assertThat(policy.decide(snapshot(50,"POSSIBLE_ACCOUNT_COMPROMISE",List.of("192.0.2.1")),NOW).action())
                .isEqualTo(ResponseAction.STRICT_RATE_LIMIT);
    }
    @Test void noSafeOrProtectedTargetFallsBackToAlertOnly(){
        var result=policy.decide(snapshot(90,"CREDENTIAL_ATTACK",List.of("127.0.0.1")),NOW);
        assertThat(result.action()).isEqualTo(ResponseAction.ALERT_ONLY);
        assertThat(result.reasons()).contains(ResponseReason.NO_SAFE_RESPONSE_TARGET);
    }
    @Test void fanoutOverflowDoesNotSelectPartialTargets(){
        var many=java.util.stream.IntStream.rangeClosed(1,51).mapToObj(i->"192.0.2."+i).toList();
        var result=policy.decide(snapshot(90,"CREDENTIAL_ATTACK",many),NOW);
        assertThat(result.action()).isEqualTo(ResponseAction.ALERT_ONLY);assertThat(result.targets()).isEmpty();
        assertThat(result.reasons()).contains(ResponseReason.TARGET_FANOUT_LIMIT_EXCEEDED);
    }
    @Test void closedCampaignDoesNotCreateRestriction(){
        var source=snapshot(90,"CREDENTIAL_ATTACK",List.of("192.0.2.1"));
        var closed=new CampaignSnapshot(source.eventId(),source.campaignId(),source.revision(),source.tenantId(),source.attackFamily(),"CLOSED",source.attackStage(),source.riskScore(),source.severity(),source.occurredAt(),source.sourceIps());
        assertThat(policy.decide(closed,NOW).reasons()).containsExactly(ResponseReason.CAMPAIGN_CLOSED);
    }
    @Test void commandIdentityIsStableAndTargetSpecific(){
        var decision=policy.decide(snapshot(90,"CREDENTIAL_ATTACK",List.of("192.0.2.1","192.0.2.2")),NOW);
        assertThat(ResponseCommand.from(decision,"192.0.2.1",properties).commandId())
                .isEqualTo(ResponseCommand.from(decision,"192.0.2.1",properties).commandId())
                .isNotEqualTo(ResponseCommand.from(decision,"192.0.2.2",properties).commandId());
    }
    private static CampaignSnapshot snapshot(int risk,String stage,List<String> targets){
        return new CampaignSnapshot(EVENT,CAMPAIGN,3,TENANT,"CREDENTIAL_STUFFING","ACTIVE",stage,risk,
                risk>=75?"CRITICAL":risk>=50?"HIGH":"MEDIUM",NOW,targets);
    }
}
