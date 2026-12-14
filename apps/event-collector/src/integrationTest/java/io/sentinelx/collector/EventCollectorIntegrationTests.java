package io.sentinelx.collector;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.UUID;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.admin.AdminClient;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.serialization.ByteArraySerializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.kafka.KafkaContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class EventCollectorIntegrationTests {
    static final UUID RUN_ID=UUID.fromString("90000000-0000-4000-8000-000000000001");
    static final Path STORAGE=Path.of(System.getProperty("java.io.tmpdir"),"sentinel-x-auth-collector-"+UUID.randomUUID());
    @Container
    static final KafkaContainer KAFKA =
            new KafkaContainer(DockerImageName.parse("apache/kafka:4.1.2"));

    @LocalServerPort int port;

    @DynamicPropertySource
    static void kafkaProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.kafka.bootstrap-servers", KAFKA::getBootstrapServers);
        registry.add("sentinel.telemetry-v2.collector.enabled",()->"true");
        registry.add("sentinel.telemetry-v2.collector.collection-run-id",RUN_ID::toString);
        registry.add("sentinel.telemetry-v2.collector.storage-root",STORAGE::toString);
        registry.add("sentinel.telemetry-v2.collector.schema-bundle-sha256",()->"a".repeat(64));
        registry.add("sentinel.telemetry-v2.collector.collector-revision",()->"integration-test");
        registry.add("sentinel.telemetry-v2.collector.started-at",()->"2026-09-01T00:00:00Z");
        for(String purpose:new String[]{"source","actor","account","instance"}){
            registry.add("sentinel.telemetry-v2.collector."+purpose+"-key-version",()->purpose+"-v2");
            registry.add("sentinel.telemetry-v2.collector."+purpose+"-key-epoch",()->"run-epoch-001");
        }
    }

    @Test
    void authKafkaAdapterPersistsBeforeAckAndRecordsDuplicateEvidence() throws Exception {
        byte[] payload="""
                {"source_schema_name":"sentinel.telemetry.source.auth","source_schema_version":"2.0.0","telemetry_source":"AUTH","event_id":"10000000-0000-4000-8000-000000000001","event_time":"2026-09-01T10:00:00.000000Z","capture_point":"AUTHENTICATION_SERVICE","availability":"OBSERVED","correlation":{"request_id":"0123456789abcdef0123456789abcdef","trace_id":null,"tenant_id":"20000000-0000-4000-8000-000000000001","actor_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","account_key":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","session_id":"30000000-0000-4000-8000-000000000001","source_id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","service_id":"nexus-hr","operation_id":null,"instance_id":null},"pseudonym_contexts":{"source":{"key_version":"source-v2","key_epoch":"run-epoch-001"},"actor":{"key_version":"actor-v2","key_epoch":"run-epoch-001"},"account":{"key_version":"account-v2","key_epoch":"run-epoch-001"},"instance":null},"payload":{"auth_event_type":"AUTHENTICATION_SUCCESS","auth_result":"SUCCESS","failure_category":null,"auth_method":"PASSWORD","role":"EMPLOYEE"}}
                """.strip().getBytes(StandardCharsets.UTF_8);
        Properties props=new Properties();
        props.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG,KAFKA.getBootstrapServers());
        props.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG,StringSerializer.class);
        props.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG,ByteArraySerializer.class);
        try(var producer=new KafkaProducer<String,byte[]>(props)){
            for(int i=0;i<2;i++){
                ProducerRecord<String,byte[]> record=new ProducerRecord<>("sentinel.telemetry.v2.auth","key",payload);
                record.headers().add("sentinel-collection-run-id",RUN_ID.toString().getBytes(StandardCharsets.US_ASCII));
                producer.send(record).get(10,TimeUnit.SECONDS);
            }
            for (String[] source : new String[][] {
                    {"sentinel.telemetry.v2.http-request", """
                    {"source_schema_name":"sentinel.telemetry.source.http-request","source_schema_version":"2.0.0","telemetry_source":"HTTP_REQUEST","event_id":"10000000-0000-4000-8000-000000000002","event_time":"2026-09-01T10:00:00.100000Z","capture_point":"APP_INGRESS","availability":"OBSERVED","correlation":{"request_id":"0123456789abcdef0123456789abcdef","trace_id":null,"tenant_id":null,"actor_id":null,"account_key":null,"session_id":null,"source_id":null,"service_id":"nexus-hr","operation_id":null,"instance_id":null},"pseudonym_contexts":{"source":null,"actor":null,"account":null,"instance":null},"payload":{"method":"GET","route_template":"/_unavailable","request_bytes":0,"measurement_basis":"APP_CONSUMED_BYTES","measurement_complete":false,"parameter_parse_state":"NOT_APPLICABLE","parameter_metadata":null}}
                    """},
                    {"sentinel.telemetry.v2.http-response", """
                    {"source_schema_name":"sentinel.telemetry.source.http-response","source_schema_version":"2.0.0","telemetry_source":"HTTP_RESPONSE","event_id":"10000000-0000-4000-8000-000000000003","event_time":"2026-09-01T10:00:00.200000Z","capture_point":"APP_EGRESS","availability":"OBSERVED","correlation":{"request_id":"0123456789abcdef0123456789abcdef","trace_id":null,"tenant_id":null,"actor_id":null,"account_key":null,"session_id":null,"source_id":null,"service_id":"nexus-hr","operation_id":null,"instance_id":null},"pseudonym_contexts":{"source":null,"actor":null,"account":null,"instance":null},"payload":{"status_code":401,"status_class":"CLIENT_ERROR","response_bytes":0,"measurement_basis":"APP_WRITTEN_BYTES","measurement_complete":true,"latency_micros":100000,"completion_state":"COMPLETED","error_category":null}}
                    """}
            }) {
                ProducerRecord<String,byte[]> http=new ProducerRecord<>(source[0],"key",source[1].strip().getBytes(StandardCharsets.UTF_8));
                http.headers().add("sentinel-collection-run-id",RUN_ID.toString().getBytes(StandardCharsets.US_ASCII));
                producer.send(http).get(10,TimeUnit.SECONDS);
            }
            producer.flush();
            Path initialOffsets=STORAGE.resolve("runs").resolve(RUN_ID.toString()).resolve("offsets.json");
            long initialDeadline=System.nanoTime()+Duration.ofSeconds(20).toNanos();
            while((!Files.exists(initialOffsets)
                    ||!Files.readString(initialOffsets).contains("\"processed_deliveries\":2")
                    ||!Files.readString(initialOffsets).contains("sentinel.telemetry.v2.http-request")
                    ||!Files.readString(initialOffsets).contains("sentinel.telemetry.v2.http-response"))
                    && System.nanoTime()<initialDeadline) Thread.sleep(100);
            byte[] application = """
                    {"source_schema_name":"sentinel.telemetry.source.application","source_schema_version":"2.0.0","telemetry_source":"APPLICATION","event_id":"10000000-0000-4000-8000-000000000004","event_time":"2026-09-01T10:00:00.300000Z","capture_point":"APPLICATION_SERVICE","availability":"OBSERVED","correlation":{"request_id":"0123456789abcdef0123456789abcdef","trace_id":null,"tenant_id":"20000000-0000-4000-8000-000000000001","actor_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","account_key":null,"session_id":"30000000-0000-4000-8000-000000000001","source_id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","service_id":"nexus-hr","operation_id":"40000000-0000-4000-8000-000000000001","instance_id":null},"pseudonym_contexts":{"source":{"key_version":"source-v2","key_epoch":"run-epoch-001"},"actor":{"key_version":"actor-v2","key_epoch":"run-epoch-001"},"account":null,"instance":null},"payload":{"action":"READ_CURRENT_IDENTITY","resource_class":"IDENTITY_PROFILE","authorization_outcome":"ALLOWED","business_outcome":"COMPLETED","record_count":null,"error_category":null}}
                    """.strip().getBytes(StandardCharsets.UTF_8);
            send(producer, "sentinel.telemetry.v2.application", application, RUN_ID);
            send(producer, "sentinel.telemetry.v2.application", application, RUN_ID);
            byte[] database = """
                    {"source_schema_name":"sentinel.telemetry.source.database","source_schema_version":"2.0.0","telemetry_source":"DATABASE","event_id":"10000000-0000-4000-8000-000000000005","event_time":"2026-09-01T10:00:00.350000Z","capture_point":"JDBC_EXECUTION","availability":"OBSERVED","correlation":{"request_id":"0123456789abcdef0123456789abcdef","trace_id":null,"tenant_id":"20000000-0000-4000-8000-000000000001","actor_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","account_key":null,"session_id":"30000000-0000-4000-8000-000000000001","source_id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","service_id":"nexus-hr","operation_id":"40000000-0000-4000-8000-000000000002","instance_id":null},"pseudonym_contexts":{"source":{"key_version":"source-v2","key_epoch":"run-epoch-001"},"actor":{"key_version":"actor-v2","key_epoch":"run-epoch-001"},"account":null,"instance":null},"payload":{"operation":"SELECT","normalization_status":"NORMALIZED","normalizer_version":"sql-normalization-v2.0.0","query_fingerprint":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","resource_class":null,"db_outcome":"SUCCESS","error_category":null,"latency_micros":1234,"rows_affected":null,"rows_returned":null,"transaction_outcome":"NOT_OBSERVED"}}
                    """.strip().getBytes(StandardCharsets.UTF_8);
            send(producer,"sentinel.telemetry.v2.database",database,RUN_ID);
            byte[] systemResource = """
                    {"source_schema_name":"sentinel.telemetry.source.system-resource","source_schema_version":"2.0.0","telemetry_source":"SYSTEM_RESOURCE","event_id":"10000000-0000-4000-8000-000000000006","event_time":"2026-09-01T10:00:10.000000Z","capture_point":"SERVICE_RESOURCE_SAMPLER","availability":"OBSERVED","correlation":{"request_id":null,"trace_id":null,"tenant_id":null,"actor_id":null,"account_key":null,"session_id":null,"source_id":null,"service_id":"nexus-hr","operation_id":null,"instance_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},"pseudonym_contexts":{"source":null,"actor":null,"account":null,"instance":{"key_version":"instance-v2","key_epoch":"run-epoch-001"}},"payload":{"sample_start":"2026-09-01T10:00:05.000000Z","sample_end":"2026-09-01T10:00:10.000000Z","capacity_revision":"nexus-hr-jvm-process-v1","metrics":{"cpu_ratio":"0.250000000","heap_used_bytes":1048576,"heap_capacity_bytes":8388608,"active_requests":null,"worker_busy":null,"worker_capacity":null,"db_pool_active":1,"db_pool_capacity":10,"db_pool_pending":0,"queue_depth":null,"queue_capacity":null,"active_connections":null},"metric_availability":{"cpu_ratio":"OBSERVED","memory":"OBSERVED","active_requests":"NOT_INSTRUMENTED","worker":"NOT_INSTRUMENTED","db_pool":"OBSERVED","queue":"NOT_APPLICABLE","active_connections":"NOT_INSTRUMENTED"}}}
                    """.strip().getBytes(StandardCharsets.UTF_8);
            send(producer,"sentinel.telemetry.v2.system-resource",systemResource,RUN_ID);
            // Conflict is deliberately last because conflict evidence rejects the collection run.
            send(producer, "sentinel.telemetry.v2.application",
                    new String(application, StandardCharsets.UTF_8).replace("\"COMPLETED\"", "\"FAILED\"")
                            .getBytes(StandardCharsets.UTF_8), RUN_ID);
        }
        Path offsets=STORAGE.resolve("runs").resolve(RUN_ID.toString()).resolve("offsets.json");
        long deadline=System.nanoTime()+Duration.ofSeconds(20).toNanos();
        while((!Files.exists(offsets)||!Files.readString(offsets).contains("sentinel.telemetry.v2.application")
                ||!Files.readString(offsets).contains("\"processed_deliveries\":3")
                ||!Files.readString(offsets).contains("sentinel.telemetry.v2.database")
                ||!Files.readString(offsets).contains("sentinel.telemetry.v2.system-resource")
                ||!Files.readString(offsets).contains("\"conflicts\":1"))
                && System.nanoTime()<deadline) Thread.sleep(100);
        assertThat(Files.readString(offsets)).contains("\"conflicts\":1")
                .contains("sentinel.telemetry.v2.application")
                .contains("sentinel.telemetry.v2.database")
                .contains("sentinel.telemetry.v2.system-resource");
        try(var files=Files.walk(STORAGE.resolve("runs").resolve(RUN_ID.toString()).resolve("canonical"))){
            assertThat(files.filter(p->p.toString().endsWith(".jsonl")).count()).isEqualTo(6);
        }
        try(var files=Files.walk(STORAGE.resolve("runs").resolve(RUN_ID.toString()).resolve("quarantine"))){
            for(Path file:files.filter(Files::isRegularFile).toList())
                assertThat(Files.readString(file)).doesNotContain(
                        "raw-secret-sentinel", "password", "raw-business-identifier", "employee_id");
        }
    }

    @Test
    void kafkaAndHealthEndpointsAreReady() throws Exception {
        try (var admin = AdminClient.create(Map.of(
                AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers(),
                AdminClientConfig.REQUEST_TIMEOUT_MS_CONFIG, "5000"))) {
            var clusterId = admin.describeCluster()
                    .clusterId()
                    .get(Duration.ofSeconds(10).toMillis(), TimeUnit.MILLISECONDS);
            assertThat(clusterId).isNotBlank();
        }

        assertThat(get("/actuator/health/liveness").statusCode()).isEqualTo(200);
        var readiness = get("/actuator/health/readiness");
        assertThat(readiness.statusCode()).isEqualTo(200);
        assertThat(readiness.body()).contains("\"status\":\"UP\"").contains("\"kafka\"");
    }

    private HttpResponse<String> get(String path) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET().build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static void send(KafkaProducer<String,byte[]> producer, String topic, byte[] payload, UUID runId)
            throws Exception {
        ProducerRecord<String,byte[]> record = new ProducerRecord<>(topic, "key", payload);
        record.headers().add("sentinel-collection-run-id", runId.toString().getBytes(StandardCharsets.US_ASCII));
        producer.send(record).get(10, TimeUnit.SECONDS);
    }
}

