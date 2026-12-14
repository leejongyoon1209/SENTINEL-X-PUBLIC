package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import io.sentinelx.nexushr.response.RedisResponseEnforcement;
import io.sentinelx.nexushr.response.ResponseCommand;
import io.sentinelx.nexushr.response.ResponseEnforcementProperties;
import io.sentinelx.nexushr.response.ResponseResultPersistenceService;
import io.sentinelx.nexushr.response.ResponseResultRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.data.redis.connection.RedisPassword;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;
import tools.jackson.databind.json.JsonMapper;

@Testcontainers
class ResponseExecutionRecoveryIntegrationTests {
    @Container static final PostgreSQLContainer<?> POSTGRES=new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("nexus_hr").withUsername("sentinel_nexus").withPassword("test-password");
    @Container static final GenericContainer<?> REDIS=new GenericContainer<>(DockerImageName.parse("redis:8"))
            .withExposedPorts(6379).withCommand("redis-server","--requirepass","test-password");
    private static final UUID TENANT=UUID.fromString("40000000-0000-0000-0000-000000000001");
    private static LettuceConnectionFactory redisConnection;private static StringRedisTemplate redis;

    @BeforeAll static void connectRedis(){
        var config=new RedisStandaloneConfiguration(REDIS.getHost(),REDIS.getMappedPort(6379));config.setPassword(RedisPassword.of("test-password"));
        redisConnection=new LettuceConnectionFactory(config);redisConnection.afterPropertiesSet();redisConnection.start();
        redis=new StringRedisTemplate(redisConnection);redis.afterPropertiesSet();
    }
    @AfterAll static void disconnectRedis(){if(redisConnection!=null)redisConnection.destroy();}

    @Test void redisExecutionSurvivesRolledBackResultTransactionAndRecoveryAfterPolicyExpiry() throws Exception {
        var dataSource=new PGSimpleDataSource();dataSource.setURL(POSTGRES.getJdbcUrl());dataSource.setUser(POSTGRES.getUsername());dataSource.setPassword(POSTGRES.getPassword());
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
        var jdbc=new NamedParameterJdbcTemplate(dataSource);jdbc.getJdbcTemplate().update(
                "INSERT INTO tenants(id,tenant_key,name,status,created_at,updated_at) VALUES (?,?,?,'ACTIVE',now(),now()) ON CONFLICT DO NOTHING",TENANT,"recovery","Recovery");
        var transactions=new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        var properties=new ResponseEnforcementProperties(true,"sentinel.response.commands","sentinel.response.results","test",
                Duration.ofSeconds(5),Duration.ofHours(24),true,Duration.ofSeconds(1),50);
        var enforcement=new RedisResponseEnforcement(redis,Clock.systemUTC(),properties);
        var persistence=new ResponseResultPersistenceService(new ResponseResultRepository(jdbc),properties,JsonMapper.builder().build());
        UUID id=UUID.randomUUID();var command=new ResponseCommand(id,id,Instant.now(),UUID.randomUUID(),1,TENANT,
                "STRICT_RATE_LIMIT","192.0.2.44",1,60,1,List.of("CRITICAL_RISK"));

        var original=enforcement.apply(command);assertThat(original.result()).isEqualTo("APPLIED");
        transactions.executeWithoutResult(status->{persistence.persist(command,original);status.setRollbackOnly();});
        assertThat(rowCount(jdbc,"response_execution_result",id)).isZero();assertThat(rowCount(jdbc,"response_result_outbox",id)).isZero();

        await().atMost(Duration.ofSeconds(5)).untilAsserted(() ->
                assertThat(redis.hasKey(RedisResponseEnforcement.policyKey(TENANT,"192.0.2.44"))).isFalse());
        assertThat(redis.hasKey(RedisResponseEnforcement.executionKey(id))).isTrue();
        var recovered=enforcement.apply(command);assertThat(recovered).isEqualTo(original);
        assertThat(redis.hasKey(RedisResponseEnforcement.policyKey(TENANT,"192.0.2.44"))).isFalse();
        transactions.executeWithoutResult(status->persistence.persist(command,recovered));
        assertThat(rowCount(jdbc,"response_execution_result",id)).isEqualTo(1);assertThat(rowCount(jdbc,"response_result_outbox",id)).isEqualTo(1);
        assertThat(jdbc.getJdbcTemplate().queryForObject("SELECT result FROM response_execution_result WHERE event_id=?",String.class,id)).isEqualTo("APPLIED");
    }
    private static int rowCount(NamedParameterJdbcTemplate jdbc,String table,UUID id){
        return jdbc.getJdbcTemplate().queryForObject("SELECT count(*) FROM "+table+" WHERE event_id=?",Integer.class,id);
    }
}
