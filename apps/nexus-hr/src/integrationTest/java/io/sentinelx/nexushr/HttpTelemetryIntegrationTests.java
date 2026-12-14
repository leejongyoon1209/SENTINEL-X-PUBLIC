package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.DriverManager;
import java.util.Base64;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import io.sentinelx.nexushr.event.SecurityEventPublisher;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.http.HttpTelemetryDurabilityService;
import org.springframework.beans.factory.annotation.Autowired;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
@SpringBootTest(webEnvironment=SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties={"nexus.response.enforcement-enabled=false","management.health.kafka.enabled=false","management.health.redis.enabled=false",
                "management.endpoint.health.validate-group-membership=false"})
class HttpTelemetryIntegrationTests {
    private static final UUID RUN_ID=UUID.fromString("90000000-0000-4000-8000-000000000005");
    @Container static final PostgreSQLContainer<?> POSTGRES=new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("nexus_hr").withUsername("sentinel_nexus").withPassword("test-password");
    @LocalServerPort int port;
    @Autowired HttpTelemetryDurabilityService durability;
    @MockitoBean SecurityEventPublisher securityEventPublisher;
    @DynamicPropertySource static void properties(DynamicPropertyRegistry registry){
        registry.add("spring.datasource.url",POSTGRES::getJdbcUrl);registry.add("spring.datasource.username",POSTGRES::getUsername);registry.add("spring.datasource.password",POSTGRES::getPassword);
        registry.add("nexus.auth.signing-secret",()->"integration-test-signing-secret-with-at-least-32-bytes");
        registry.add("nexus.security-events.correlation-secret",()->"integration-test-correlation-secret-with-at-least-32-bytes");
        registry.add("nexus.telemetry-v2.enabled",()->"true");registry.add("nexus.telemetry-v2.http-publication.enabled",()->"true");
        registry.add("nexus.telemetry-v2.http-publication.collection-run-id",RUN_ID::toString);
        String[] domains={"source","actor","account","instance"};for(int i=0;i<domains.length;i++){int value=i+1;String domain=domains[i];
            registry.add("nexus.telemetry-v2."+domain+".secret-base64",()->key(value));
            registry.add("nexus.telemetry-v2."+domain+".version",()->domain+"-v2");registry.add("nexus.telemetry-v2."+domain+".epoch",()->"run-epoch-001");}
    }
    @Test void applicationReachedRoutedAndSecurityRejectedRequestsPersistPairedPrivacySafeEvents() throws Exception {
        HttpRequest login=HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+port+"/api/v1/auth/login?rawQuery=secret"))
                .header("Content-Type","application/json").POST(HttpRequest.BodyPublishers.ofString("{\"tenant\":\"missing\",\"email\":\"private@example.test\",\"password\":\"raw-secret\"}")).build();
        assertThat(HttpClient.newHttpClient().send(login,HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(401);
        HttpRequest denied=HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+port+"/private/raw-path-value?token=secret")).GET().build();
        assertThat(HttpClient.newHttpClient().send(denied,HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(401);
        try(var connection=DriverManager.getConnection(POSTGRES.getJdbcUrl(),POSTGRES.getUsername(),POSTGRES.getPassword());
                var statement=connection.prepareStatement("SELECT topic,payload FROM http_telemetry_outbox ORDER BY created_at,event_id");var rows=statement.executeQuery()){
            int count=0;boolean request=false,response=false,unavailable=false,routed=false;List<String> observed=new ArrayList<>();
            while(rows.next()){count++;String topic=rows.getString(1);String payload=rows.getString(2);
                observed.add(topic+":"+(payload==null?"REJECTED":payload));
                request|=topic.equals("sentinel.telemetry.v2.http-request");response|=topic.equals("sentinel.telemetry.v2.http-response");unavailable|=payload.contains("/_unavailable");
                routed|=payload.contains("/api/v1/auth/login");
                assertThat(payload).doesNotContain("private@example.test","raw-secret","rawQuery","raw-path-value","token=secret");}
            assertThat(count).as(observed.toString()).isEqualTo(4);assertThat(request).isTrue();assertThat(response).isTrue();assertThat(unavailable).isTrue();assertThat(routed).isTrue();
        }
        var info=HttpClient.newHttpClient().send(HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:"+port+"/actuator/info")).GET().build(),HttpResponse.BodyHandlers.ofString());
        assertThat(info.statusCode()).isEqualTo(200);
        assertThat(info.body()).contains("\"pairedRequestResponse\":2","\"requestWithoutResponse\":0","\"responseWithoutRequest\":0",
                // The info request itself is OPEN while its response body is being rendered.
                "\"openIngress\":1","\"terminalComplete\":2","\"terminalIncomplete\":0");

        // Deterministic crash-boundary simulation: only trusted ingress is recorded.
        // A new database connection (repository/service recreation equivalent) still sees OPEN.
        var interrupted=new RequestTelemetryContext("fedcba9876543210fedcba9876543210",RequestIdOrigin.APPLICATION_GENERATED,
                java.time.Instant.parse("2026-10-04T00:01:00Z"),"nexus-hr");
        durability.recordIngress(interrupted);
        try(var connection=DriverManager.getConnection(POSTGRES.getJdbcUrl(),POSTGRES.getUsername(),POSTGRES.getPassword());
                var statement=connection.prepareStatement("SELECT state FROM http_telemetry_lifecycle WHERE collection_run_id=? AND request_id=?")){
            statement.setObject(1,RUN_ID);statement.setString(2,interrupted.requestId());
            try(var row=statement.executeQuery()){assertThat(row.next()).isTrue();assertThat(row.getString(1)).isEqualTo("OPEN");}
        }
    }
    private static String key(int value){byte[] bytes=new byte[32];java.util.Arrays.fill(bytes,(byte)value);return Base64.getEncoder().encodeToString(bytes);}
}
