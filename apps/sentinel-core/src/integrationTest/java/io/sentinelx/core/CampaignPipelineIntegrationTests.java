package io.sentinelx.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sentinelx.core.campaign.AttackFamily;
import io.sentinelx.core.campaign.Campaign;
import io.sentinelx.core.campaign.CampaignAction;
import io.sentinelx.core.campaign.CampaignOutboxEvent;
import io.sentinelx.core.campaign.CampaignOutboxPublisher;
import io.sentinelx.core.campaign.CampaignOutboxRepository;
import io.sentinelx.core.campaign.CampaignOutboxStatus;
import io.sentinelx.core.campaign.CampaignOutboxTransport;
import io.sentinelx.core.campaign.CampaignPublicationException;
import io.sentinelx.core.campaign.CampaignRepository;
import io.sentinelx.core.campaign.CampaignService;
import io.sentinelx.core.campaign.DetectionEvent;
import io.sentinelx.core.campaign.DetectionVariant;
import io.sentinelx.core.campaign.DeterministicIds;
import io.sentinelx.core.campaign.KafkaCampaignOutboxTransport;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.admin.AdminClient;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.kafka.KafkaContainer;
import org.testcontainers.utility.DockerImageName;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Testcontainers
@Import(CampaignPipelineIntegrationTests.TransportTestConfiguration.class)
@SpringBootTest(properties = {
        "sentinel.campaign.close-sweep-enabled=false",
        "sentinel.campaign.outbox-poll-interval=PT1H",
        "sentinel.campaign.environment=test",
        "sentinel.campaign.input-topic=sentinel.detections",
        "sentinel.campaign.output-topic=sentinel.campaigns",
        "sentinel.campaign.consumer-group=sentinel-core-campaign-integration-v1",
        "sentinel.response.policy-enabled=false",
        "management.health.redis.enabled=false",
        "management.endpoint.health.group.readiness.include=readinessState,db,kafka"
})
class CampaignPipelineIntegrationTests {
    private static final String INPUT_TOPIC = "sentinel.detections";
    private static final String OUTPUT_TOPIC = "sentinel.campaigns";
    private static final String CONSUMER_GROUP = "sentinel-core-campaign-integration-v1";
    private static final UUID TENANT = UUID.fromString("40000000-0000-0000-0000-000000000001");
    private static final Instant START = Instant.parse("2026-08-09T06:00:00Z");

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("sentinel_core")
            .withUsername("sentinel_core")
            .withPassword("test-password");

    @Container
    static final KafkaContainer KAFKA = new KafkaContainer(DockerImageName.parse("apache/kafka:4.1.2"));

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("spring.kafka.bootstrap-servers", KAFKA::getBootstrapServers);
    }

    @BeforeAll
    static void createTopics() throws Exception {
        try (var admin = AdminClient.create(Map.of(
                AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers()))) {
            admin.createTopics(List.of(
                    new NewTopic(INPUT_TOPIC, 1, (short) 1),
                    new NewTopic(OUTPUT_TOPIC, 1, (short) 1))).all().get(15, TimeUnit.SECONDS);
        }
    }

    @Autowired ObjectMapper objectMapper;
    @Autowired JdbcTemplate jdbc;
    @Autowired CampaignRepository repository;
    @Autowired CampaignOutboxRepository outboxRepository;
    @Autowired CampaignService service;
    @Autowired CampaignOutboxPublisher outboxPublisher;
    @Autowired ControllableCampaignOutboxTransport transport;
    @Autowired TransactionTemplate transactions;

    @Test
    void transactionalOutboxSurvivesFailurePreservesPayloadOrderingAndAtomicity() throws Exception {
        assertThat(tableExists("security_campaign")).isTrue();
        assertThat(tableExists("campaign_detection")).isTrue();
        assertThat(tableExists("campaign_outbox")).isTrue();
        assertThat(indexExists("ix_campaign_outbox_pending")).isTrue();
        assertThat(indexExists("ix_campaign_outbox_aggregate")).isTrue();

        try (var output = campaignConsumer()) {
            output.subscribe(List.of(OUTPUT_TOPIC));
            output.poll(Duration.ofMillis(500));

            UUID firstId = UUID.fromString("8307dbf9-a2cc-502c-9b7d-d7bfa021d306");
            transport.fail();
            sendDetection(firstId, "CONCENTRATED", START, 8);
            sendDetection(firstId, "CONCENTRATED", START, 8);
            awaitDatabaseCounts(1, 1, 1, Duration.ofSeconds(30));
            awaitCommittedOffset(2, Duration.ofSeconds(20));

            CampaignOutboxEvent pendingCreated = outboxForRevision(1);
            String revisionOnePayload = pendingCreated.payload();
            assertThat(pendingCreated.status()).isEqualTo(CampaignOutboxStatus.PENDING);
            assertThat(pendingCreated.attemptCount()).isZero();

            outboxPublisher.publishPending();
            CampaignOutboxEvent failed = outboxForRevision(1);
            assertThat(failed.status()).isEqualTo(CampaignOutboxStatus.PENDING);
            assertThat(failed.attemptCount()).isEqualTo(1);
            assertThat(failed.lastAttemptAt()).isNotNull();
            assertThat(failed.publishedAt()).isNull();
            assertThat(repository.campaignCount()).isEqualTo(1);
            assertThat(repository.detectionCount()).isEqualTo(1);

            transport.recover();
            outboxPublisher.publishPending();
            JsonNode created = awaitAction(output, "CREATED", Duration.ofSeconds(20));
            CampaignOutboxEvent publishedCreated = outboxForRevision(1);
            assertThat(publishedCreated.status()).isEqualTo(CampaignOutboxStatus.PUBLISHED);
            assertThat(publishedCreated.attemptCount()).isEqualTo(2);
            assertThat(publishedCreated.publishedAt()).isNotNull();
            assertThat(created.get("event_id").asText()).isEqualTo(pendingCreated.eventId().toString());

            UUID updateId = UUID.fromString("d643f0b8-d329-5f46-95df-58985a67b7f0");
            sendDetection(updateId, "DISTRIBUTED", START.plusSeconds(30), 20);
            awaitDatabaseCounts(1, 2, 2, Duration.ofSeconds(20));
            outboxPublisher.publishPending();
            JsonNode updated = awaitAction(output, "UPDATED", Duration.ofSeconds(20));

            UUID transitionId = UUID.fromString("ddb3e9fb-0c6a-5fc2-8c10-548090c092b2");
            sendDetection(transitionId, "SUCCESS_TRANSITION", START.plusSeconds(60), 20);
            awaitDatabaseCounts(1, 3, 3, Duration.ofSeconds(20));
            outboxPublisher.publishPending();
            JsonNode escalated = awaitAction(output, "ESCALATED", Duration.ofSeconds(20));

            assertThat(List.of(
                    created.get("revision").asLong(),
                    updated.get("revision").asLong(),
                    escalated.get("revision").asLong())).containsExactly(1L, 2L, 3L);
            assertThat(escalated.get("attack_stage").asText()).isEqualTo("POSSIBLE_ACCOUNT_COMPROMISE");
            assertThat(escalated.get("risk_score").asInt()).isGreaterThan(created.get("risk_score").asInt());

            JsonNode immutableRevisionOne = objectMapper.readTree(outboxForRevision(1).payload());
            assertThat(outboxForRevision(1).payload()).isEqualTo(revisionOnePayload);
            assertThat(immutableRevisionOne.get("revision").asLong()).isEqualTo(1);
            assertThat(immutableRevisionOne.get("risk_score").asInt()).isEqualTo(created.get("risk_score").asInt());
            assertThat(immutableRevisionOne.get("event_id").asText()).isEqualTo(created.get("event_id").asText());

            sendDetection(transitionId, "SUCCESS_TRANSITION", START.plusSeconds(60), 20);
            awaitCommittedOffset(5, Duration.ofSeconds(20));
            assertThat(repository.detectionCount()).isEqualTo(3);
            assertThat(outboxRepository.count()).isEqualTo(3);

            UUID campaignId = UUID.fromString(escalated.get("campaign_id").asText());
            long revisionBeforeRollback = jdbc.queryForObject(
                    "SELECT revision FROM security_campaign WHERE campaign_id=?", Long.class, campaignId);
            DetectionEvent conflicting = directDetection(firstId, DetectionVariant.CONCENTRATED, START.plusSeconds(61), 8);
            assertThatThrownBy(() -> transactions.executeWithoutResult(ignored -> {
                var current = repository.findByIdForUpdate(campaignId).orElseThrow();
                repository.updateCampaign(current.accept(conflicting, START.plusSeconds(61)));
                repository.insertDetection(conflicting, campaignId, START.plusSeconds(61));
            })).isInstanceOf(DataIntegrityViolationException.class);
            assertThat(jdbc.queryForObject(
                    "SELECT revision FROM security_campaign WHERE campaign_id=?", Long.class, campaignId))
                    .isEqualTo(revisionBeforeRollback);

            try (var executor = Executors.newFixedThreadPool(4)) {
                var futures = new ArrayList<java.util.concurrent.Future<?>>();
                for (int index = 0; index < 8; index++) {
                    int sequence = index;
                    futures.add(executor.submit(() -> service.process(
                            directDetection(
                                    UUID.nameUUIDFromBytes(("concurrent-" + sequence).getBytes()),
                                    DetectionVariant.CONCENTRATED,
                                    START.plusSeconds(61 + sequence),
                                    8),
                            START.plusSeconds(61 + sequence))));
                }
                for (var future : futures) future.get(30, TimeUnit.SECONDS);
            }
            awaitDatabaseCounts(1, 11, 11, Duration.ofSeconds(30));
            assertThat(jdbc.queryForObject(
                    "SELECT revision FROM security_campaign WHERE campaign_id=?", Long.class, campaignId)).isEqualTo(11L);

            Instant lastDetection = START.plusSeconds(68);
            assertThat(service.close(campaignId, lastDetection.plus(Duration.ofMinutes(10)).minusSeconds(1))).isEmpty();
            Instant closeAt = lastDetection.plus(Duration.ofMinutes(10));
            assertThat(service.close(campaignId, closeAt)).isPresent();
            assertThat(jdbc.queryForObject(
                    "SELECT status FROM security_campaign WHERE campaign_id=?", String.class, campaignId))
                    .isEqualTo("CLOSED");
            assertThat(jdbc.queryForObject(
                    "SELECT status FROM campaign_outbox WHERE aggregate_id=? AND event_action='CLOSED'",
                    String.class, campaignId)).isEqualTo("PENDING");

            JsonNode closed = awaitActionWithPublishing(output, "CLOSED", Duration.ofSeconds(30));
            assertThat(closed.get("revision").asLong()).isEqualTo(12);
            assertThat(closed.get("campaign_status").asText()).isEqualTo("CLOSED");

            UUID laterId = UUID.fromString("63dcf896-7014-591e-9b8a-625ec44ca37b");
            sendDetection(laterId, "DISTRIBUTED", closeAt.plusSeconds(1), 20);
            awaitDatabaseCounts(2, 12, 13, Duration.ofSeconds(20));
            JsonNode reopenedAsNew = awaitActionWithPublishing(output, "CREATED", Duration.ofSeconds(20));
            assertThat(reopenedAsNew.get("campaign_id").asText()).isNotEqualTo(campaignId.toString());

            verifyOutboxConstraintEnforcement();
            verifyOutboxInsertFailureRollsBackCampaignAndDetection();
        }
    }

    private KafkaConsumer<String, String> campaignConsumer() {
        Properties properties = new Properties();
        properties.put(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers());
        properties.put(ConsumerConfig.GROUP_ID_CONFIG, "campaign-output-it-" + UUID.randomUUID());
        properties.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");
        properties.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class);
        properties.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class);
        return new KafkaConsumer<>(properties);
    }

    private void verifyOutboxConstraintEnforcement() {
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO campaign_outbox (
                    event_id, aggregate_type, aggregate_id, campaign_revision, event_action,
                    topic, payload, status, created_at, attempt_count
                ) VALUES (?, 'SECURITY_CAMPAIGN', ?, 1, 'CREATED',
                          'sentinel.campaigns', '{}'::jsonb, 'PUBLISHED', now(), -1)
                """, UUID.randomUUID(), UUID.randomUUID()))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    private void verifyOutboxInsertFailureRollsBackCampaignAndDetection() {
        DetectionEvent detection = directDetection(
                UUID.fromString("b8e3895f-b16a-50b7-a096-753413794d64"),
                DetectionVariant.CONCENTRATED,
                START.plus(Duration.ofHours(1)),
                8);
        Campaign expected = Campaign.create(detection, detection.occurredAt());
        UUID eventId = DeterministicIds.campaignEventId(
                expected.campaignId(), expected.revision(), CampaignAction.CREATED);
        jdbc.update("""
                INSERT INTO campaign_outbox (
                    event_id, aggregate_type, aggregate_id, campaign_revision, event_action,
                    topic, payload, status, created_at, attempt_count
                ) VALUES (?, 'SECURITY_CAMPAIGN', ?, 1, 'CREATED',
                          'sentinel.campaigns', '{}'::jsonb, 'PENDING', now(), 0)
                """, eventId, expected.campaignId());

        assertThatThrownBy(() -> service.process(detection, detection.occurredAt()))
                .isInstanceOf(DataIntegrityViolationException.class);
        assertThat(jdbc.queryForObject(
                "SELECT COUNT(*) FROM security_campaign WHERE campaign_id=?", Long.class, expected.campaignId()))
                .isZero();
        assertThat(jdbc.queryForObject(
                "SELECT COUNT(*) FROM campaign_detection WHERE detection_event_id=?", Long.class, detection.eventId()))
                .isZero();
    }

    private CampaignOutboxEvent outboxForRevision(long revision) {
        UUID eventId = jdbc.queryForObject(
                "SELECT event_id FROM campaign_outbox WHERE campaign_revision=? ORDER BY created_at LIMIT 1",
                UUID.class, revision);
        return outboxRepository.findPendingByIdForUpdateSkipLocked(eventId)
                .orElseGet(() -> mapPublishedOutbox(eventId));
    }

    private CampaignOutboxEvent mapPublishedOutbox(UUID eventId) {
        return jdbc.queryForObject("""
                SELECT event_id, aggregate_type, aggregate_id, campaign_revision, event_action,
                       topic, payload::text, status, created_at, published_at,
                       attempt_count, last_attempt_at
                FROM campaign_outbox WHERE event_id=?
                """, (result, row) -> new CampaignOutboxEvent(
                result.getObject("event_id", UUID.class),
                result.getString("aggregate_type"),
                result.getObject("aggregate_id", UUID.class),
                result.getLong("campaign_revision"),
                CampaignAction.valueOf(result.getString("event_action")),
                result.getString("topic"),
                result.getString("payload"),
                CampaignOutboxStatus.valueOf(result.getString("status")),
                result.getTimestamp("created_at").toInstant(),
                result.getTimestamp("published_at") == null ? null : result.getTimestamp("published_at").toInstant(),
                result.getInt("attempt_count"),
                result.getTimestamp("last_attempt_at") == null ? null : result.getTimestamp("last_attempt_at").toInstant()),
                eventId);
    }

    private boolean tableExists(String table) {
        Integer count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='public' AND table_name=?",
                Integer.class, table);
        return count != null && count == 1;
    }

    private boolean indexExists(String index) {
        Integer count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM pg_indexes WHERE schemaname='public' AND indexname=?", Integer.class, index);
        return count != null && count == 1;
    }

    private void sendDetection(UUID id, String variant, Instant occurredAt, int spread) throws Exception {
        Properties properties = new Properties();
        properties.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers());
        properties.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class);
        properties.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class);
        try (var producer = new KafkaProducer<String, String>(properties)) {
            producer.send(new ProducerRecord<>(INPUT_TOPIC, TENANT.toString(),
                    detectionPayload(id, variant, occurredAt, spread))).get(15, TimeUnit.SECONDS);
        }
    }

    private static DetectionEvent directDetection(
            UUID id, DetectionVariant variant, Instant occurredAt, int spread) {
        return new DetectionEvent(
                id,
                occurredAt,
                UUID.nameUUIDFromBytes(("feature-" + id).getBytes()),
                UUID.nameUUIDFromBytes(("source-" + id).getBytes()),
                TENANT,
                variant,
                spread);
    }

    private String detectionPayload(UUID id, String variant, Instant occurredAt, int spread) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("event_id", id.toString());
        event.put("schema_name", "sentinel.credential-stuffing.rule-detection");
        event.put("schema_version", 1);
        event.put("event_type", "CREDENTIAL_STUFFING_RULE_DETECTION");
        event.put("occurred_at", occurredAt.toString());
        event.put("detected_at", occurredAt.plusSeconds(1).toString());
        event.put("feature_snapshot_id", UUID.nameUUIDFromBytes(("feature-" + id).getBytes()).toString());
        event.put("source_event_id", UUID.nameUUIDFromBytes(("source-" + id).getBytes()).toString());
        event.put("request_id", "campaign-integration-" + id);
        event.put("trace_id", null);
        event.put("tenant_id", TENANT.toString());
        event.put("detection_type", "CREDENTIAL_STUFFING");
        event.put("detection_variant", variant);
        event.put("detector_id", "credential-stuffing-rule-detector");
        event.put("detector_version", "1");
        event.put("matched_rules", List.of("CREDENTIAL_STUFFING_" + variant + "_V1"));
        event.put("reason_codes", List.of("HIGH_ACCOUNT_SPREAD"));
        event.put("evidence", List.of(Map.of(
                "rule_id", "CREDENTIAL_STUFFING_" + variant + "_V1",
                "metric", "tenant_unique_failed_accounts_5m",
                "observed", spread,
                "operator", ">=",
                "threshold", 8)));
        event.put("source_service", "detection-service");
        event.put("environment", "test");
        return objectMapper.writeValueAsString(event);
    }

    private JsonNode awaitAction(KafkaConsumer<String, String> consumer, String action, Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            for (var record : consumer.poll(Duration.ofSeconds(1))) {
                JsonNode event = objectMapper.readTree(record.value());
                if (action.equals(event.get("event_action").asText())) return event;
            }
        }
        throw new AssertionError("Campaign action not observed: " + action);
    }

    private JsonNode awaitActionWithPublishing(
            KafkaConsumer<String, String> consumer, String action, Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            outboxPublisher.publishPending();
            for (var record : consumer.poll(Duration.ofMillis(500))) {
                JsonNode event = objectMapper.readTree(record.value());
                if (action.equals(event.get("event_action").asText())) return event;
            }
        }
        throw new AssertionError("Campaign action not observed: " + action);
    }

    private void awaitDatabaseCounts(
            long campaigns, long detections, long outbox, Duration timeout) throws InterruptedException {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            if (repository.campaignCount() == campaigns
                    && repository.detectionCount() == detections
                    && outboxRepository.count() == outbox) return;
            Thread.sleep(200);
        }
        assertThat(repository.campaignCount()).isEqualTo(campaigns);
        assertThat(repository.detectionCount()).isEqualTo(detections);
        assertThat(outboxRepository.count()).isEqualTo(outbox);
    }

    private void awaitCommittedOffset(long minimumOffset, Duration timeout) throws Exception {
        long deadline = System.nanoTime() + timeout.toNanos();
        try (var admin = AdminClient.create(Map.of(
                AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers()))) {
            while (System.nanoTime() < deadline) {
                var offsets = admin.listConsumerGroupOffsets(CONSUMER_GROUP)
                        .partitionsToOffsetAndMetadata().get(5, TimeUnit.SECONDS);
                var metadata = offsets.get(new TopicPartition(INPUT_TOPIC, 0));
                if (metadata != null && metadata.offset() >= minimumOffset) return;
                Thread.sleep(200);
            }
        }
        throw new AssertionError("Detection consumer offset did not reach " + minimumOffset);
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class TransportTestConfiguration {
        @Bean
        @Primary
        ControllableCampaignOutboxTransport controllableCampaignOutboxTransport(
                KafkaCampaignOutboxTransport delegate) {
            return new ControllableCampaignOutboxTransport(delegate);
        }
    }

    static final class ControllableCampaignOutboxTransport implements CampaignOutboxTransport {
        private final KafkaCampaignOutboxTransport delegate;
        private volatile boolean failing;

        ControllableCampaignOutboxTransport(KafkaCampaignOutboxTransport delegate) {
            this.delegate = delegate;
        }

        void fail() {
            failing = true;
        }

        void recover() {
            failing = false;
        }

        @Override
        public void publish(CampaignOutboxEvent event) {
            if (failing) {
                throw new CampaignPublicationException(
                        "simulated Kafka outage", new IllegalStateException("test transport unavailable"));
            }
            delegate.publish(event);
        }
    }
}
