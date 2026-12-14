package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;

import io.sentinelx.nexushr.response.RedisResponseEnforcement;
import io.sentinelx.nexushr.response.ResponseCommand;
import io.sentinelx.nexushr.response.ResponseEnforcementProperties;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisPassword;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import java.util.concurrent.TimeUnit;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

@Testcontainers
class ResponseEnforcementIntegrationTests {
    @Container static final GenericContainer<?> REDIS=new GenericContainer<>(DockerImageName.parse("redis:8"))
            .withExposedPorts(6379).withCommand("redis-server","--requirepass","test-password");
    private static final UUID TENANT_A=UUID.fromString("40000000-0000-0000-0000-000000000001");
    private static final UUID TENANT_B=UUID.fromString("40000000-0000-0000-0000-000000000002");
    private static LettuceConnectionFactory connection;
    private static StringRedisTemplate redis;
    private RedisResponseEnforcement enforcement;

    @BeforeAll static void connect(){
        var config=new RedisStandaloneConfiguration(REDIS.getHost(),REDIS.getMappedPort(6379));
        config.setPassword(RedisPassword.of("test-password")); connection=new LettuceConnectionFactory(config);
        connection.afterPropertiesSet(); connection.start(); redis=new StringRedisTemplate(connection);redis.afterPropertiesSet();
    }
    @AfterAll static void disconnect(){if(connection!=null)connection.destroy();}
    @BeforeEach void reset(){redis.getConnectionFactory().getConnection().serverCommands().flushDb();
        enforcement=new RedisResponseEnforcement(redis,Clock.systemUTC(),new ResponseEnforcementProperties(true,
                "sentinel.response.commands","sentinel.response.results","test",Duration.ofSeconds(5),Duration.ofHours(24),
                true,Duration.ofSeconds(1),50));}

    @Test void temporaryAllowsFiveThenRejectsSixth(){
        assertThat(enforcement.apply(command(TENANT_A,"192.0.2.10","TEMPORARY_RATE_LIMIT",5,300)).result()).isEqualTo("APPLIED");
        for(int i=0;i<5;i++)assertThat(enforcement.check(TENANT_A,"192.0.2.10").allowed()).isTrue();
        var rejected=enforcement.check(TENANT_A,"192.0.2.10");assertThat(rejected.allowed()).isFalse();assertThat(rejected.retryAfterSeconds()).isPositive();
    }
    @Test void strictAllowsOneAndDoesNotDowngrade(){
        assertThat(enforcement.apply(command(TENANT_A,"192.0.2.10","STRICT_RATE_LIMIT",1,900)).result()).isEqualTo("APPLIED");
        assertThat(enforcement.apply(command(TENANT_A,"192.0.2.10","TEMPORARY_RATE_LIMIT",5,300)).reasonCode())
                .isEqualTo("STRONGER_POLICY_ALREADY_ACTIVE");
        assertThat(enforcement.check(TENANT_A,"192.0.2.10").allowed()).isTrue();
        assertThat(enforcement.check(TENANT_A,"192.0.2.10").allowed()).isFalse();
    }
    @Test void commandReplayIsIdempotentAndTenantSourceAreIsolated(){
        var command=command(TENANT_A,"192.0.2.10","STRICT_RATE_LIMIT",1,900);
        assertThat(enforcement.apply(command)).isEqualTo(enforcement.apply(command));
        assertThat(enforcement.check(TENANT_B,"192.0.2.10").allowed()).isTrue();
        assertThat(enforcement.check(TENANT_A,"192.0.2.11").allowed()).isTrue();
    }
    @Test void staleCommandDoesNotCreatePolicy(){
        var stale=command(TENANT_A,"192.0.2.10","STRICT_RATE_LIMIT",1,1,Instant.now().minusSeconds(5));
        assertThat(enforcement.apply(stale).reasonCode()).isEqualTo("EXPIRED_COMMAND");
        assertThat(redis.hasKey(RedisResponseEnforcement.policyKey(TENANT_A,"192.0.2.10"))).isFalse();
    }
    @Test void redisTtlNaturallyRemovesPolicy() throws Exception {
        var command=command(TENANT_A,"192.0.2.10","STRICT_RATE_LIMIT",1,1);
        var original=enforcement.apply(command);
        Thread.sleep(1300);
        assertThat(redis.hasKey(RedisResponseEnforcement.policyKey(TENANT_A,"192.0.2.10"))).isFalse();
        assertThat(redis.hasKey(RedisResponseEnforcement.executionKey(command.commandId()))).isTrue();
        assertThat(enforcement.apply(command)).isEqualTo(original);
        assertThat(redis.hasKey(RedisResponseEnforcement.policyKey(TENANT_A,"192.0.2.10"))).isFalse();
    }
    @Test void replayDoesNotExtendEnforcementOrExecutionEvidenceTtl() throws Exception {
        var command=command(TENANT_A,"192.0.2.10","TEMPORARY_RATE_LIMIT",5,30);
        var original=enforcement.apply(command);
        Long policyBefore=redis.getExpire(RedisResponseEnforcement.policyKey(TENANT_A,"192.0.2.10"),TimeUnit.MILLISECONDS);
        Long evidenceBefore=redis.getExpire(RedisResponseEnforcement.executionKey(command.commandId()),TimeUnit.MILLISECONDS);
        Thread.sleep(50);assertThat(enforcement.apply(command)).isEqualTo(original);
        assertThat(redis.getExpire(RedisResponseEnforcement.policyKey(TENANT_A,"192.0.2.10"),TimeUnit.MILLISECONDS)).isLessThanOrEqualTo(policyBefore);
        assertThat(redis.getExpire(RedisResponseEnforcement.executionKey(command.commandId()),TimeUnit.MILLISECONDS)).isLessThanOrEqualTo(evidenceBefore);
    }
    private static ResponseCommand command(UUID tenant,String source,String action,int limit,int ttl){return command(tenant,source,action,limit,ttl,Instant.now());}
    private static ResponseCommand command(UUID tenant,String source,String action,int limit,int ttl,Instant issued){
        UUID id=UUID.randomUUID();return new ResponseCommand(id,id,issued,UUID.randomUUID(),3,tenant,action,source,limit,60,ttl,List.of("TEST"));
    }
}
