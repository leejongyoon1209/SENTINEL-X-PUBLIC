package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetrySuppression;
import io.sentinelx.nexushr.event.SecurityEventPublisher;
import io.sentinelx.nexushr.response.EnforcementResult;
import io.sentinelx.nexushr.response.ResponseCommand;
import io.sentinelx.nexushr.response.ResponseResultRepository;
import io.sentinelx.nexushr.tenant.Tenant;
import io.sentinelx.nexushr.tenant.TenantRepository;
import io.sentinelx.nexushr.tenant.TenantStatus;
import java.sql.DriverManager;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.ObjectMapper;

@Testcontainers
@SpringBootTest(properties={"nexus.response.enforcement-enabled=false","management.health.kafka.enabled=false","management.health.redis.enabled=false","management.endpoint.health.validate-group-membership=false"})
class DatabaseTelemetryIntegrationTests{
    private static final UUID RUN=UUID.fromString("90000000-0000-4000-8000-000000000007");
    @Container static final PostgreSQLContainer<?> POSTGRES=new PostgreSQLContainer<>("postgres:18").withDatabaseName("nexus_hr").withUsername("sentinel_nexus").withPassword("test-password");
    @Autowired TenantRepository tenants;@Autowired ResponseResultRepository responseResults;@Autowired JdbcTemplate jdbc;@Autowired ObjectMapper mapper;@Autowired PlatformTransactionManager transactions;@MockitoBean SecurityEventPublisher securityEvents;
    private Tenant tenant;
    @DynamicPropertySource static void properties(DynamicPropertyRegistry r){r.add("spring.datasource.url",POSTGRES::getJdbcUrl);r.add("spring.datasource.username",POSTGRES::getUsername);r.add("spring.datasource.password",POSTGRES::getPassword);r.add("nexus.auth.signing-secret",()->"integration-test-signing-secret-with-at-least-32-bytes");r.add("nexus.security-events.correlation-secret",()->"integration-test-correlation-secret-with-at-least-32-bytes");r.add("nexus.telemetry-v2.enabled",()->"true");r.add("nexus.telemetry-v2.database-publication.enabled",()->"true");r.add("nexus.telemetry-v2.database-publication.collection-run-id",RUN::toString);for(int i=0;i<4;i++){int value=i+1;String domain=new String[]{"source","actor","account","instance"}[i];r.add("nexus.telemetry-v2."+domain+".secret-base64",()->key(value));r.add("nexus.telemetry-v2."+domain+".version",()->domain+"-v2");r.add("nexus.telemetry-v2."+domain+".epoch",()->"run-epoch-001");}}
    @BeforeEach void setup(){try(var ignored=DatabaseTelemetrySuppression.open()){jdbc.update("DELETE FROM database_telemetry_outbox");tenants.deleteAll();tenant=tenants.save(Tenant.create("database-telemetry","Database Telemetry",TenantStatus.ACTIVE));}}
    @Test void jpaAndJdbcTemplateShareBoundaryAndNeverRetainBindValues()throws Exception{
        assertThat(tenants.findByTenantKey("RAW_SEARCH_SENTINEL")).isEmpty();
        UUID commandId=UUID.randomUUID();var command=new ResponseCommand(commandId,commandId,Instant.now(),UUID.randomUUID(),1,tenant.getId(),"TEMPORARY_RATE_LIMIT","RAW_TOKEN_SENTINEL",1,60,60,List.of("TEST"));var result=new EnforcementResult("APPLIED","TEMPORARY_RATE_LIMIT",Instant.now(),Instant.now().plusSeconds(60),"TEST");responseResults.insertResultAndOutbox(command,result,"sentinel.response.results","{\"safe\":true}");
        List<String> payloads=payloads();assertThat(payloads).isNotEmpty();assertThat(payloads.stream().anyMatch(p->p.contains("\"operation\":\"SELECT\""))).isTrue();assertThat(payloads.stream().anyMatch(p->p.contains("\"operation\":\"INSERT\""))).isTrue();for(String payload:payloads){assertThat(payload).doesNotContain("RAW_SEARCH_SENTINEL","RAW_TOKEN_SENTINEL","response_execution_result","select ","insert ","update ","delete ","test-password");var json=mapper.readTree(payload);assertThat(json.at("/payload/query_fingerprint").asText()).hasSize(64);assertThat(json.at("/payload/transaction_outcome").asText()).isEqualTo("NOT_OBSERVED");}
    }
    @Test void deterministicConstraintFailureKeepsOriginalExceptionAndSafeCategory(){
        assertThatThrownBy(()->jdbc.update("INSERT INTO tenants(id,tenant_key,name,status,created_at,updated_at) VALUES (?,?,?,?,now(),now())",UUID.randomUUID(),tenant.getTenantKey(),"RAW_EMPLOYEE_ID_SENTINEL","ACTIVE")).isInstanceOf(DataIntegrityViolationException.class);
        assertThat(payloads().stream().filter(p->p.contains("CONSTRAINT_VIOLATION")).count()).isEqualTo(1);for(String payload:payloads())assertThat(payload).doesNotContain("RAW_EMPLOYEE_ID_SENTINEL",tenant.getTenantKey(),"duplicate key","tenants");
    }
    @Test void telemetryOutboxDoesNotObserveItself(){tenants.findByTenantKey("missing");int before=payloads().size();payloads();assertThat(payloads()).hasSize(before);}
    @Test void laterBusinessRollbackDoesNotRelabelObservedExecutionAsCommitted(){String key="rolled-back-tenant";assertThatThrownBy(()->new TransactionTemplate(transactions).executeWithoutResult(status->{jdbc.update("INSERT INTO tenants(id,tenant_key,name,status,created_at,updated_at) VALUES (?,?,?,?,now(),now())",UUID.randomUUID(),key,"Rollback","ACTIVE");throw new IllegalStateException("business rollback");})).isInstanceOf(IllegalStateException.class);try(var ignored=DatabaseTelemetrySuppression.open()){assertThat(jdbc.queryForObject("SELECT count(*) FROM tenants WHERE tenant_key=?",Integer.class,key)).isZero();}assertThat(payloads().stream().anyMatch(p->p.contains("\"operation\":\"INSERT\"")&&p.contains("\"transaction_outcome\":\"NOT_OBSERVED\""))).isTrue();}
    private List<String> payloads(){try(var ignored=DatabaseTelemetrySuppression.open();var connection=DriverManager.getConnection(POSTGRES.getJdbcUrl(),POSTGRES.getUsername(),POSTGRES.getPassword());var statement=connection.prepareStatement("SELECT payload FROM database_telemetry_outbox WHERE payload IS NOT NULL ORDER BY created_at,event_id");var rows=statement.executeQuery()){var values=new java.util.ArrayList<String>();while(rows.next())values.add(rows.getString(1));return values;}catch(Exception exception){throw new IllegalStateException(exception);}}
    private static String key(int value){byte[] bytes=new byte[32];java.util.Arrays.fill(bytes,(byte)value);return Base64.getEncoder().encodeToString(bytes);}
}
