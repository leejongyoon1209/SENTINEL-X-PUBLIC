package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.DriverManager;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.kafka.KafkaContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class NexusHrIntegrationTests {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("nexus_hr")
            .withUsername("sentinel_nexus")
            .withPassword("test-password");
    @Container static final KafkaContainer KAFKA=new KafkaContainer(DockerImageName.parse("apache/kafka:4.1.2"));
    @Container static final GenericContainer<?> REDIS=new GenericContainer<>(DockerImageName.parse("redis:8"))
            .withExposedPorts(6379).withCommand("redis-server","--requirepass","test-password");

    @LocalServerPort int port;

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("spring.kafka.bootstrap-servers", KAFKA::getBootstrapServers);
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
        registry.add("spring.data.redis.password", () -> "test-password");
        registry.add("nexus.auth.signing-secret", () -> "integration-test-signing-secret-with-at-least-32-bytes");
        registry.add("nexus.security-events.correlation-secret",
                () -> "integration-test-correlation-secret-with-at-least-32-bytes");
        registry.add("nexus.dev-seed.enabled", () -> "true");
        registry.add("nexus.dev-seed.password", () -> "integration-password");
    }

    @Test
    void flywayAndHealthEndpointsAreReady() throws Exception {
        try (var connection = DriverManager.getConnection(
                        POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.prepareStatement(
                        "SELECT COUNT(*) FROM information_schema.tables "
                                + "WHERE table_schema='public' AND table_name='app_metadata'");
                var result = statement.executeQuery()) {
            assertThat(result.next()).isTrue();
            assertThat(result.getInt(1)).isEqualTo(1);
        }

        assertThat(get("/actuator/health/liveness").statusCode()).isEqualTo(200);
        var readiness = get("/actuator/health/readiness");
        assertThat(readiness.statusCode()).isEqualTo(200);
        assertThat(readiness.body()).contains("\"status\":\"UP\"").contains("\"db\"").contains("\"kafka\"").contains("\"redis\"");
    }

    @Test
    void responseCommandAppliesStrictLoginOnlyRateLimitAndPublishesResult() throws Exception {
        UUID tenantId;
        try(var connection=DriverManager.getConnection(POSTGRES.getJdbcUrl(),POSTGRES.getUsername(),POSTGRES.getPassword());
                var statement=connection.prepareStatement("SELECT id FROM tenants WHERE tenant_key='acme'");var result=statement.executeQuery()){
            assertThat(result.next()).isTrue();tenantId=result.getObject(1,UUID.class);
        }
        UUID commandId=UUID.randomUUID();
        String command="""
                {"event_id":"%s","schema_name":"sentinel.response-command.event","schema_version":1,"event_type":"RESPONSE_COMMAND",
                "command_id":"%s","issued_at":"%s","campaign_id":"%s","campaign_revision":3,
                "source_campaign_event_id":"%s","tenant_id":"%s","action":"STRICT_RATE_LIMIT","target_type":"SOURCE_IP","target_value":"127.0.0.1",
                "scope":"AUTHENTICATION_LOGIN","limit":1,"window_seconds":60,"ttl_seconds":900,"reason_codes":["CRITICAL_RISK"]}
                """.formatted(commandId,commandId,Instant.now(),UUID.randomUUID(),UUID.randomUUID(),tenantId);
        try(var results=responseResults();var producer=responseProducer()){
            results.subscribe(List.of("sentinel.response.results"));results.poll(Duration.ofMillis(500));
            producer.send(new ProducerRecord<>("sentinel.response.commands",commandId.toString(),command)).get();producer.flush();
            var records=results.poll(Duration.ofSeconds(20));
            assertThat(records).anySatisfy(record->assertThat(record.value()).contains(commandId.toString()).contains("\"result\": \"APPLIED\""));
        }
        try(var connection=DriverManager.getConnection(POSTGRES.getJdbcUrl(),POSTGRES.getUsername(),POSTGRES.getPassword());
                var statement=connection.prepareStatement("SELECT r.result,o.status FROM response_execution_result r JOIN response_result_outbox o USING(event_id) WHERE r.command_id=?")){
            statement.setObject(1,commandId);try(var rows=statement.executeQuery()){assertThat(rows.next()).isTrue();assertThat(rows.getString(1)).isEqualTo("APPLIED");assertThat(rows.getString(2)).isEqualTo("PUBLISHED");}
        }
        assertThat(postLogin()).isEqualTo(401);
        assertThat(postLogin()).isEqualTo(429);
        assertThat(get("/actuator/health/liveness").statusCode()).isEqualTo(200);
    }

    private HttpResponse<String> get(String path) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET().build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
    }

    private int postLogin() throws Exception {
        var request=HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+port+"/api/v1/auth/login"))
                .header("Content-Type","application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"tenant\":\"acme\",\"email\":\"demo@acme.example\",\"password\":\"wrong\"}"))
                .build();
        return HttpClient.newHttpClient().send(request,HttpResponse.BodyHandlers.ofString()).statusCode();
    }
    private KafkaProducer<String,String> responseProducer(){
        return new KafkaProducer<>(Map.of(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG,KAFKA.getBootstrapServers(),
                ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG,StringSerializer.class,ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG,StringSerializer.class));
    }
    private KafkaConsumer<String,String> responseResults(){
        var properties=new Properties();properties.put(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG,KAFKA.getBootstrapServers());
        properties.put(ConsumerConfig.GROUP_ID_CONFIG,"nexus-response-test-"+UUID.randomUUID());properties.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG,"earliest");
        properties.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG,StringDeserializer.class);properties.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG,StringDeserializer.class);
        return new KafkaConsumer<>(properties);
    }
}
