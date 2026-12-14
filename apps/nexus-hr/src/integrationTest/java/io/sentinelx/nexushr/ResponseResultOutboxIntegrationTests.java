package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sentinelx.nexushr.response.EnforcementResult;
import io.sentinelx.nexushr.response.ResponseCommand;
import io.sentinelx.nexushr.response.ResponseEnforcementProperties;
import io.sentinelx.nexushr.response.ResponseResultOutboxAttemptService;
import io.sentinelx.nexushr.response.ResponseResultOutboxTransport;
import io.sentinelx.nexushr.response.ResponseResultPersistenceService;
import io.sentinelx.nexushr.response.ResponseResultPublicationException;
import io.sentinelx.nexushr.response.ResponseResultRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.json.JsonMapper;

@Testcontainers
class ResponseResultOutboxIntegrationTests {
    @Container static final PostgreSQLContainer<?> POSTGRES=new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("nexus_hr").withUsername("sentinel_nexus").withPassword("test-password");
    private static final UUID TENANT=UUID.fromString("40000000-0000-0000-0000-000000000001");
    private NamedParameterJdbcTemplate jdbc;private TransactionTemplate transactions;
    private ResponseResultPersistenceService persistence;private ResponseResultRepository repository;
    private RecordingTransport transport;private ResponseResultOutboxAttemptService attempts;

    @BeforeEach void setup(){
        var dataSource=new PGSimpleDataSource();dataSource.setURL(POSTGRES.getJdbcUrl());dataSource.setUser(POSTGRES.getUsername());dataSource.setPassword(POSTGRES.getPassword());
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
        jdbc=new NamedParameterJdbcTemplate(dataSource);jdbc.getJdbcTemplate().update("DELETE FROM response_result_outbox");
        jdbc.getJdbcTemplate().update("DELETE FROM response_execution_result");
        jdbc.getJdbcTemplate().update("INSERT INTO tenants(id,tenant_key,name,status,created_at,updated_at) VALUES (?,?,?,'ACTIVE',now(),now()) ON CONFLICT DO NOTHING",TENANT,"task61","Task 6.1");
        transactions=new TransactionTemplate(new DataSourceTransactionManager(dataSource));repository=new ResponseResultRepository(jdbc);
        var properties=new ResponseEnforcementProperties(true,"sentinel.response.commands","sentinel.response.results","test",
                Duration.ofSeconds(5),Duration.ofHours(24),true,Duration.ofSeconds(1),50);
        persistence=new ResponseResultPersistenceService(repository,properties,JsonMapper.builder().build());
        transport=new RecordingTransport();attempts=new ResponseResultOutboxAttemptService(repository,transport,Clock.systemUTC());
    }

    @Test void kafkaFailureLeavesPendingAndRecoveryPublishesImmutablePayload(){
        var command=command();var result=result();transactions.executeWithoutResult(s->persistence.persist(command,result));
        transport.fail=true;transactions.executeWithoutResult(s->attempts.publish(command.commandId()));
        assertThat(status(command.commandId())).isEqualTo("PENDING");
        transport.fail=false;transactions.executeWithoutResult(s->attempts.publish(command.commandId()));
        assertThat(status(command.commandId())).isEqualTo("PUBLISHED");assertThat(transport.payloads).hasSize(1).allSatisfy(p->assertThat(p).contains("\"result\": \"APPLIED\""));
    }

    @Test void publishThenStatusRollbackRepublishesSamePhysicalEvent(){
        var command=command();transactions.executeWithoutResult(s->persistence.persist(command,result()));
        transactions.executeWithoutResult(s->{attempts.publish(command.commandId());s.setRollbackOnly();});
        assertThat(status(command.commandId())).isEqualTo("PENDING");
        transactions.executeWithoutResult(s->attempts.publish(command.commandId()));
        assertThat(transport.payloads).hasSize(2);assertThat(transport.payloads.get(1)).isEqualTo(transport.payloads.get(0));
        assertThat(status(command.commandId())).isEqualTo("PUBLISHED");
    }

    @Test void replayCreatesOneLogicalRowAndRejectsConflictingMeaning(){
        var command=command();var original=result();transactions.executeWithoutResult(s->persistence.persist(command,original));
        transactions.executeWithoutResult(s->persistence.persist(command,original));
        assertThat(count("response_execution_result",command.commandId())).isEqualTo(1);
        assertThat(count("response_result_outbox",command.commandId())).isEqualTo(1);
        var conflicting=new EnforcementResult("NOOP","STRICT_RATE_LIMIT",original.executedAt(),original.expiresAt(),"EXPIRED_COMMAND");
        assertThatThrownBy(()->transactions.executeWithoutResult(s->persistence.persist(command,conflicting)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("conflicting response result payload");
    }

    private String status(UUID id){return jdbc.getJdbcTemplate().queryForObject("SELECT status FROM response_result_outbox WHERE event_id=?",String.class,id);}
    private int count(String table,UUID id){return jdbc.getJdbcTemplate().queryForObject("SELECT count(*) FROM "+table+" WHERE event_id=?",Integer.class,id);}
    private static ResponseCommand command(){UUID id=UUID.randomUUID();return new ResponseCommand(id,id,Instant.now(),UUID.randomUUID(),3,TENANT,
            "STRICT_RATE_LIMIT","192.0.2.10",1,60,900,List.of("CRITICAL_RISK"));}
    private static EnforcementResult result(){var now=Instant.now();return new EnforcementResult("APPLIED","STRICT_RATE_LIMIT",now,now.plusSeconds(900),"POLICY_APPLIED");}
    private static final class RecordingTransport implements ResponseResultOutboxTransport {
        boolean fail;final List<String> payloads=new ArrayList<>();
        @Override public void publish(ResponseResultRepository.PendingResult result){if(fail)throw new ResponseResultPublicationException(new IllegalStateException("Kafka unavailable"));payloads.add(result.payload());}
    }
}
