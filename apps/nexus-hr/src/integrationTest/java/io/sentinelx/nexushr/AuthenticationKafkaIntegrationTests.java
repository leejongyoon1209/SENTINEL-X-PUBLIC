package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;

import io.sentinelx.nexushr.tenant.Tenant;
import io.sentinelx.nexushr.tenant.TenantRepository;
import io.sentinelx.nexushr.tenant.TenantStatus;
import io.sentinelx.nexushr.user.AccountStatus;
import io.sentinelx.nexushr.user.NexusUser;
import io.sentinelx.nexushr.user.NexusUserRepository;
import io.sentinelx.nexushr.user.UserRole;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.Base64;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.admin.AdminClient;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.kafka.KafkaContainer;
import org.testcontainers.utility.DockerImageName;
import tools.jackson.databind.ObjectMapper;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "nexus.response.enforcement-enabled=false")
class AuthenticationKafkaIntegrationTests {
    private static final String TOPIC = "sentinel.app.security";
    private static final String V2_TOPIC = "sentinel.telemetry.v2.auth";
    private static final UUID RUN_ID=UUID.fromString("90000000-0000-4000-8000-000000000002");
    private static final String PASSWORD = "synthetic-kafka-test-password";

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("nexus_hr")
            .withUsername("sentinel_nexus")
            .withPassword("test-password");

    @Container
    static final KafkaContainer KAFKA = new KafkaContainer(DockerImageName.parse("apache/kafka:4.1.2"));

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("spring.kafka.bootstrap-servers", KAFKA::getBootstrapServers);
        registry.add("nexus.auth.signing-secret", () -> "kafka-integration-signing-secret-with-at-least-32-bytes");
        registry.add("nexus.security-events.environment", () -> "test");
        registry.add("nexus.security-events.correlation-secret",
                () -> "kafka-integration-correlation-secret-with-at-least-32-bytes");
        registry.add("nexus.telemetry-v2.enabled",()->"true");
        registry.add("nexus.telemetry-v2.auth-publication.enabled",()->"true");
        registry.add("nexus.telemetry-v2.auth-publication.publisher-enabled",()->"true");
        registry.add("nexus.telemetry-v2.auth-publication.collection-run-id",RUN_ID::toString);
        for(String purpose:new String[]{"source","actor","account","instance"}){
            String material=Base64.getEncoder().encodeToString((purpose+"-integration-key-material-000000000000").getBytes());
            registry.add("nexus.telemetry-v2."+purpose+".secret-base64",()->material);
            registry.add("nexus.telemetry-v2."+purpose+".version",()->purpose+"-v2");
            registry.add("nexus.telemetry-v2."+purpose+".epoch",()->"run-epoch-001");
        }
    }

    @LocalServerPort int port;
    @Autowired TenantRepository tenants;
    @Autowired NexusUserRepository users;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired ObjectMapper objectMapper;

    @BeforeEach
    void setUp() throws Exception {
        try (var admin = AdminClient.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers()))) {
            admin.createTopics(List.of(new NewTopic(TOPIC, 1, (short) 1),
                    new NewTopic(V2_TOPIC,1,(short)1))).all().get(15, TimeUnit.SECONDS);
        }
        var tenant = tenants.save(Tenant.create("kafka-test", "Kafka Test", TenantStatus.ACTIVE));
        users.save(NexusUser.create(tenant, "event@example.test", passwordEncoder.encode(PASSWORD),
                UserRole.EMPLOYEE, AccountStatus.ACTIVE));
    }

    @Test
    void authenticationEventIsSerializedPublishedAndConsumedFromSharedTopic() throws Exception {
        Properties properties = new Properties();
        properties.put(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers());
        properties.put(ConsumerConfig.GROUP_ID_CONFIG, "nexus-auth-it-" + UUID.randomUUID());
        properties.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");
        properties.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class);
        properties.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class);

        try (var consumer = new KafkaConsumer<String, String>(properties)) {
            consumer.subscribe(List.of(TOPIC,V2_TOPIC));
            consumer.poll(Duration.ofMillis(500));

            String body = objectMapper.writeValueAsString(Map.of(
                    "tenant", "kafka-test", "email", "event@example.test", "password", PASSWORD));
            var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/auth/login"))
                    .header("Content-Type", "application/json")
                    .header("X-Request-ID", "req-kafka-integration")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            var response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(200);
            String canonicalRequestId = response.headers().firstValue("X-Request-ID").orElseThrow();
            assertThat(canonicalRequestId).matches("^[0-9a-f]{32}$").isNotEqualTo("req-kafka-integration");

            String observed = null;
            String observedV2 = null;
            String observedRunHeader = null;
            long deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
            while ((observed == null || observedV2 == null) && System.nanoTime() < deadline) {
                for (var record : consumer.poll(Duration.ofSeconds(1))) {
                    if (record.topic().equals(TOPIC) && record.value().contains("\"event_type\":\"AUTHENTICATION_SUCCESS\"")) {
                        observed = record.value();
                    }
                    if(record.topic().equals(V2_TOPIC) && record.value().contains("\"auth_event_type\":\"AUTHENTICATION_SUCCESS\"")){
                        observedV2=record.value();
                        var header=record.headers().lastHeader("sentinel-collection-run-id");
                        observedRunHeader=header==null?null:new String(header.value());
                    }
                }
            }

            assertThat(observed).isNotNull();
            var event = objectMapper.readTree(observed);
            assertThat(event.get("schema_name").asText()).isEqualTo("nexus.authentication.application-event");
            assertThat(event.get("schema_version").asInt()).isEqualTo(2);
            assertThat(event.get("request_id").asText()).isEqualTo(canonicalRequestId);
            assertThat(event.get("tenant_id").asText()).isNotBlank();
            assertThat(event.get("user_id").asText()).isNotBlank();
            assertThat(event.get("session_id").asText()).isNotBlank();
            var payload = event.get("payload");
            assertThat(payload.get("account_correlation_key").asText()).matches("^[a-f0-9]{64}$");
            assertThat(payload.get("account_correlation_key_version").asText()).isEqualTo("v1");
            assertThat(payload.get("source_ip").asText()).isEqualTo("127.0.0.1");
            assertThat(payload.get("authentication_result").asText()).isEqualTo("SUCCESS");
            assertThat(payload.get("http_method").asText()).isEqualTo("POST");
            assertThat(payload.get("http_route").asText()).isEqualTo("/api/v1/auth/login");
            assertThat(observed).doesNotContain(PASSWORD, "event@example.test", "accessToken", "refreshToken",
                    "password_hash", "kafka-integration-correlation-secret-with-at-least-32-bytes");

            assertThat(observedV2).isNotNull().doesNotContain("127.0.0.1","event@example.test",PASSWORD,
                    "kafka-integration-correlation-secret-with-at-least-32-bytes");
            var v2=objectMapper.readTree(observedV2);
            assertThat(v2.path("source_schema_name").asText()).isEqualTo("sentinel.telemetry.source.auth");
            assertThat(v2.path("payload").path("auth_result").asText()).isEqualTo("SUCCESS");
            assertThat(v2.path("correlation").path("request_id").asText()).isEqualTo(canonicalRequestId);
            assertThat(v2.path("correlation").path("account_key").asText()).matches("^[0-9a-f]{64}$");
            assertThat(v2.path("correlation").path("actor_id").asText()).matches("^[0-9a-f]{64}$");
            assertThat(observedRunHeader).isEqualTo(RUN_ID.toString());

            String rejectedBody=objectMapper.writeValueAsString(Map.of(
                    "tenant","kafka-test","email","event@example.test","password","synthetic-wrong-password"));
            var rejectedRequest=HttpRequest.newBuilder(
                            URI.create("http://127.0.0.1:"+port+"/api/v1/auth/login"))
                    .header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(rejectedBody)).build();
            assertThat(HttpClient.newHttpClient().send(rejectedRequest,HttpResponse.BodyHandlers.ofString()).statusCode())
                    .isEqualTo(401);
            String failedV2=null;
            deadline=System.nanoTime()+Duration.ofSeconds(20).toNanos();
            while(failedV2==null && System.nanoTime()<deadline){
                for(var record:consumer.poll(Duration.ofSeconds(1))){
                    if(record.topic().equals(V2_TOPIC)
                            && record.value().contains("\"auth_event_type\":\"AUTHENTICATION_FAILURE\"")){
                        failedV2=record.value(); break;
                    }
                }
            }
            assertThat(failedV2).isNotNull().doesNotContain("event@example.test","synthetic-wrong-password");
            var failed=objectMapper.readTree(failedV2);
            assertThat(failed.path("payload").path("failure_category").asText()).isEqualTo("BAD_CREDENTIALS");
            assertThat(failed.path("correlation").path("actor_id").isNull()).isTrue();
            assertThat(failed.path("correlation").path("session_id").isNull()).isTrue();
        }
    }
}
