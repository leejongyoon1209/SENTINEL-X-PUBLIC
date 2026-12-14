package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryPseudonymizer;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoUnit;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
final class SystemResourceSourceEventFactory {
    private static final java.time.format.DateTimeFormatter UTC =
            new DateTimeFormatterBuilder().appendInstant(6).toFormatter();
    private final ObjectMapper mapper;
    private final TelemetryPseudonymizer pseudonymizer;
    private final TelemetryV2Properties telemetry;
    private final SystemResourceTelemetryProperties properties;

    SystemResourceSourceEventFactory(ObjectMapper mapper, TelemetryPseudonymizer pseudonymizer,
            TelemetryV2Properties telemetry, SystemResourceTelemetryProperties properties) {
        this.mapper = mapper; this.pseudonymizer = pseudonymizer;
        this.telemetry = telemetry; this.properties = properties;
    }

    Created create(SystemResourceObservation observation) {
        if (!observation.sampleEnd().isAfter(observation.sampleStart()))
            throw new IllegalArgumentException("resource sample interval must be positive");
        if ("OBSERVED".equals(observation.availability()) != observation.measurement().anyObserved())
            throw new IllegalArgumentException("resource observation availability is inconsistent");
        Long heapUsed = observation.measurement().heapUsedBytes().value();
        Long heapCapacity = observation.measurement().heapCapacityBytes().value();
        if (heapUsed != null && heapCapacity != null && heapUsed > heapCapacity)
            throw new IllegalArgumentException("heap usage exceeds capacity");
        PseudonymIdentifier instance = pseudonymizer.instance(properties.instanceScope())
                .orElseThrow(() -> new IllegalStateException("instance pseudonymization is unavailable"));
        if (!instance.keyVersion().equals(telemetry.instance().version())
                || !instance.keyEpoch().equals(telemetry.instance().epoch()))
            throw new IllegalStateException("instance pseudonym epoch mismatch");
        ObjectNode root = mapper.createObjectNode();
        root.put("source_schema_name", "sentinel.telemetry.source.system-resource");
        root.put("source_schema_version", "2.0.0");
        root.put("telemetry_source", "SYSTEM_RESOURCE");
        root.put("event_id", observation.eventId().toString());
        root.put("event_time", timestamp(observation.sampleEnd()));
        root.put("capture_point", "SERVICE_RESOURCE_SAMPLER");
        root.put("availability", observation.availability());
        ObjectNode correlation = root.putObject("correlation");
        correlation.putNull("request_id"); correlation.putNull("trace_id");
        correlation.putNull("tenant_id"); correlation.putNull("actor_id");
        correlation.putNull("account_key"); correlation.putNull("session_id");
        correlation.putNull("source_id"); correlation.put("service_id", telemetry.serviceId());
        correlation.putNull("operation_id"); correlation.put("instance_id", instance.value());
        ObjectNode contexts = root.putObject("pseudonym_contexts");
        contexts.putNull("source"); contexts.putNull("actor"); contexts.putNull("account");
        ObjectNode instanceContext = contexts.putObject("instance");
        instanceContext.put("key_version", instance.keyVersion());
        instanceContext.put("key_epoch", instance.keyEpoch());
        ObjectNode payload = root.putObject("payload");
        payload.put("sample_start", timestamp(observation.sampleStart()));
        payload.put("sample_end", timestamp(observation.sampleEnd()));
        payload.put("capacity_revision", properties.capacityRevision());
        writeMetrics(payload.putObject("metrics"), observation.measurement());
        writeAvailability(payload.putObject("metric_availability"), observation.measurement());
        return new Created(mapper.writeValueAsString(root),
                telemetry.serviceId() + ":" + instance.value());
    }

    private static void writeMetrics(ObjectNode node, ResourceMeasurement value) {
        ratio(node, "cpu_ratio", value.cpuRatio());
        count(node, "heap_used_bytes", value.heapUsedBytes(), 0);
        count(node, "heap_capacity_bytes", value.heapCapacityBytes(), 1);
        count(node, "active_requests", value.activeRequests(), 0);
        count(node, "worker_busy", value.workerBusy(), 0);
        count(node, "worker_capacity", value.workerCapacity(), 1);
        count(node, "db_pool_active", value.dbPoolActive(), 0);
        count(node, "db_pool_capacity", value.dbPoolCapacity(), 1);
        count(node, "db_pool_pending", value.dbPoolPending(), 0);
        count(node, "queue_depth", value.queueDepth(), 0);
        count(node, "queue_capacity", value.queueCapacity(), 1);
        count(node, "active_connections", value.activeConnections(), 0);
    }

    private static void ratio(ObjectNode node, String name, ResourceMeasurement.Metric<Double> metric) {
        if (metric.availability() != ResourceMeasurement.Availability.OBSERVED) {
            node.putNull(name); return;
        }
        double value = metric.value();
        if (!Double.isFinite(value) || value < 0 || value > 1)
            throw new IllegalArgumentException("invalid resource ratio");
        node.put(name, BigDecimal.valueOf(value).setScale(9, RoundingMode.HALF_UP).toPlainString());
    }

    private static void count(ObjectNode node, String name, ResourceMeasurement.Metric<Long> metric,
            long minimum) {
        if (metric.availability() != ResourceMeasurement.Availability.OBSERVED) {
            node.putNull(name); return;
        }
        long value = metric.value();
        if (value < minimum) throw new IllegalArgumentException("invalid resource metric");
        node.put(name, value);
    }

    private static void writeAvailability(ObjectNode node, ResourceMeasurement value) {
        node.put("cpu_ratio", value.cpuRatio().availability().name());
        node.put("memory", group(value.heapUsedBytes(), value.heapCapacityBytes()).name());
        node.put("active_requests", value.activeRequests().availability().name());
        node.put("worker", group(value.workerBusy(), value.workerCapacity()).name());
        node.put("db_pool", group(value.dbPoolActive(), value.dbPoolCapacity(), value.dbPoolPending()).name());
        node.put("queue", group(value.queueDepth(), value.queueCapacity()).name());
        node.put("active_connections", value.activeConnections().availability().name());
    }

    @SafeVarargs
    private static ResourceMeasurement.Availability group(ResourceMeasurement.Metric<Long>... metrics) {
        ResourceMeasurement.Availability first = metrics[0].availability();
        for (var metric : metrics) if (metric.availability() != first)
            throw new IllegalArgumentException("grouped resource metrics require one availability state");
        return first;
    }

    private static String timestamp(java.time.Instant instant) {
        return UTC.format(instant.truncatedTo(ChronoUnit.MICROS));
    }
    record Created(String payload, String partitionKey) {}
}
