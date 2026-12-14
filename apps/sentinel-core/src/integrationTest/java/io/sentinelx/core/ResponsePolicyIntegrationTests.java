package io.sentinelx.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sentinelx.core.response.CampaignSnapshot;
import io.sentinelx.core.response.ResponseService;
import io.sentinelx.core.response.ResponseRepository;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
@SpringBootTest(properties={"sentinel.campaign.enabled=false","sentinel.campaign.consumer-enabled=false",
        "sentinel.campaign.close-sweep-enabled=false","sentinel.response.outbox-poll-interval=PT1H",
        "sentinel.response.consumer-enabled=false","sentinel.response.result-consumer-enabled=false",
        "sentinel.response.outbox-publisher-enabled=false","management.health.kafka.enabled=false",
        "management.health.redis.enabled=false","management.endpoint.health.group.readiness.include=readinessState,db"})
class ResponsePolicyIntegrationTests {
    @Container static final PostgreSQLContainer<?> POSTGRES=new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("sentinel_core").withUsername("sentinel_core").withPassword("test-password");
    private static final UUID TENANT=UUID.fromString("40000000-0000-0000-0000-000000000001");
    @DynamicPropertySource static void properties(DynamicPropertyRegistry registry){
        registry.add("spring.datasource.url",POSTGRES::getJdbcUrl);registry.add("spring.datasource.username",POSTGRES::getUsername);
        registry.add("spring.datasource.password",POSTGRES::getPassword);
    }
    @Autowired ResponseService service; @Autowired ResponseRepository repository; @Autowired JdbcTemplate jdbc;
    @BeforeEach void clear(){jdbc.update("DELETE FROM response_command_outbox");jdbc.update("DELETE FROM response_result");jdbc.update("DELETE FROM response_command");jdbc.update("DELETE FROM response_decision");}

    @Test void decisionCommandsAndOutboxAreAtomicAndReplayDeduplicated(){
        UUID event=UUID.randomUUID();var campaign=snapshot(event,90,"CREDENTIAL_ATTACK",List.of("192.0.2.2","192.0.2.1"));
        assertThat(service.process(campaign,Instant.parse("2026-08-10T10:00:00Z"))).isTrue();
        assertThat(service.process(campaign,Instant.parse("2026-08-10T10:01:00Z"))).isFalse();
        assertThat(count("response_decision")).isEqualTo(1);assertThat(count("response_command")).isEqualTo(2);assertThat(count("response_command_outbox")).isEqualTo(2);
        assertThat(jdbc.queryForList("SELECT target_value FROM response_command ORDER BY target_value",String.class))
                .containsExactly("192.0.2.1","192.0.2.2");
    }
    @Test void alertOnlyNoTargetAndFanoutCreateNoCommands(){
        service.process(snapshot(UUID.randomUUID(),40,"CREDENTIAL_ATTACK",List.of("192.0.2.1")),Instant.now());
        service.process(snapshot(UUID.randomUUID(),90,"CREDENTIAL_ATTACK",List.of()),Instant.now());
        var many=java.util.stream.IntStream.rangeClosed(1,51).mapToObj(i->"198.51.100."+i).toList();
        service.process(snapshot(UUID.randomUUID(),90,"CREDENTIAL_ATTACK",many),Instant.now());
        assertThat(count("response_decision")).isEqualTo(3);assertThat(count("response_command")).isZero();
        assertThat(jdbc.queryForList("SELECT decision_action FROM response_decision",String.class)).containsOnly("ALERT_ONLY");
    }
    @Test void identicalResultReplayDeduplicatesAndConflictingMeaningFails(){
        service.process(snapshot(UUID.randomUUID(),90,"CREDENTIAL_ATTACK",List.of("192.0.2.1")),Instant.now());
        UUID commandId=jdbc.queryForObject("SELECT command_id FROM response_command",UUID.class);
        String applied="{\"event_id\":\""+commandId+"\",\"result\":\"APPLIED\"}";
        repository.insertResult(applied,commandId,commandId,"APPLIED","STRICT_RATE_LIMIT",Instant.now(),Instant.now().plusSeconds(900),"POLICY_APPLIED");
        repository.insertResult(applied,commandId,commandId,"APPLIED","STRICT_RATE_LIMIT",Instant.now(),Instant.now().plusSeconds(900),"POLICY_APPLIED");
        assertThat(count("response_result")).isEqualTo(1);
        String conflict="{\"event_id\":\""+commandId+"\",\"result\":\"NOOP\"}";
        assertThatThrownBy(()->repository.insertResult(conflict,commandId,commandId,"NOOP","STRICT_RATE_LIMIT",Instant.now(),null,"EXPIRED_COMMAND"))
                .hasMessageContaining("conflicting response result");
    }
    private long count(String table){return jdbc.queryForObject("SELECT COUNT(*) FROM "+table,Long.class);}
    private static CampaignSnapshot snapshot(UUID event,int risk,String stage,List<String> targets){
        return new CampaignSnapshot(event,UUID.randomUUID(),3,TENANT,"CREDENTIAL_STUFFING","ACTIVE",stage,risk,
                risk>=75?"CRITICAL":risk>=50?"HIGH":"MEDIUM",Instant.parse("2026-08-10T09:59:00Z"),targets);
    }
}
