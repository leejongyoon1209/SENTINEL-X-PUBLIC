package io.sentinelx.nexushr.auth.telemetry.v2.http;

import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.Instant;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.UUID;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
final class HttpTelemetrySourceEventFactory {
    private static final java.time.format.DateTimeFormatter UTC =
            new DateTimeFormatterBuilder().appendInstant(6).toFormatter();
    private final ObjectMapper mapper;
    private final TelemetryV2Properties keys;
    HttpTelemetrySourceEventFactory(ObjectMapper mapper, TelemetryV2Properties keys) {
        this.mapper = mapper; this.keys = keys;
    }
    CreatedEvent request(RequestTelemetryContext context, HttpTelemetryObservation observation) {
        ObjectNode root = common(context, "HTTP_REQUEST", "sentinel.telemetry.source.http-request",
                "APP_INGRESS", context.requestStartTime());
        ObjectNode payload = root.putObject("payload");
        payload.put("method", method(observation.method()));
        payload.put("route_template", observation.routeTemplate());
        payload.put("request_bytes", observation.requestBytes());
        payload.put("measurement_basis", "APP_CONSUMED_BYTES");
        payload.put("measurement_complete", observation.requestMeasurementComplete());
        var structure = observation.parameterStructure();
        payload.put("parameter_parse_state", structure == null ? "NOT_APPLICABLE" : structure.state());
        if (structure == null || structure.summary() == null) payload.putNull("parameter_metadata");
        else {
            var summary = structure.summary();
            ObjectNode metadata = payload.putObject("parameter_metadata");
            metadata.put("count", summary.count());
            metadata.put("count_overflow", summary.countOverflow());
            metadata.put("non_empty_count", summary.nonEmptyCount());
            metadata.put("min_length", summary.minLength());
            metadata.put("median_length", summary.medianLength());
            metadata.put("max_length", summary.maxLength());
            metadata.put("total_length", summary.totalLength());
            metadata.put("total_length_overflow", summary.totalLengthOverflow());
            var classes = metadata.putObject("character_class_counts");
            classes.put("alpha", summary.alpha());
            classes.put("digit", summary.digit());
            classes.put("whitespace", summary.whitespace());
            classes.put("symbol", summary.symbol());
        }
        return serialize(root, HttpTelemetryProperties.REQUEST_TOPIC);
    }
    CreatedEvent response(RequestTelemetryContext context, HttpTelemetryObservation observation) {
        ObjectNode root = common(context, "HTTP_RESPONSE", "sentinel.telemetry.source.http-response",
                "APP_EGRESS", observation.completedAt());
        ObjectNode payload = root.putObject("payload");
        int status = observation.statusCode();
        if (status >= 100 && status <= 599) payload.put("status_code", status); else payload.putNull("status_code");
        String statusClass = statusClass(status);
        if (statusClass == null) payload.putNull("status_class"); else payload.put("status_class", statusClass);
        payload.put("response_bytes", observation.responseBytes());
        payload.put("measurement_basis", "APP_WRITTEN_BYTES");
        payload.put("measurement_complete", observation.responseMeasurementComplete());
        payload.put("latency_micros", observation.latencyMicros());
        payload.put("completion_state", observation.completionState());
        if (observation.errorCategory() == null) payload.putNull("error_category");
        else payload.put("error_category", observation.errorCategory());
        return serialize(root, HttpTelemetryProperties.RESPONSE_TOPIC);
    }
    private ObjectNode common(RequestTelemetryContext context, String source, String schema,
            String capturePoint, Instant eventTime) {
        if (context == null) throw new IllegalArgumentException("trusted request telemetry context is required");
        var snapshot = context.snapshot();
        verifyEpoch(snapshot.sourceId(), keys.source(), "source");
        verifyEpoch(snapshot.accountKey(), keys.account(), "account");
        verifyEpoch(snapshot.actorId(), keys.actor(), "actor");
        ObjectNode root = mapper.createObjectNode();
        root.put("source_schema_name", schema); root.put("source_schema_version", "2.0.0");
        root.put("telemetry_source", source); root.put("event_id", UUID.randomUUID().toString());
        root.put("event_time", UTC.format(eventTime.truncatedTo(ChronoUnit.MICROS)));
        root.put("capture_point", capturePoint); root.put("availability", "OBSERVED");
        ObjectNode correlation = root.putObject("correlation");
        nullable(correlation,"request_id",snapshot.requestId()); nullable(correlation,"trace_id",snapshot.traceId());
        nullable(correlation,"tenant_id",snapshot.tenantId()); nullable(correlation,"actor_id",value(snapshot.actorId()));
        nullable(correlation,"account_key",value(snapshot.accountKey())); nullable(correlation,"session_id",snapshot.sessionId());
        nullable(correlation,"source_id",value(snapshot.sourceId())); nullable(correlation,"service_id",snapshot.serviceId());
        correlation.putNull("operation_id"); correlation.putNull("instance_id");
        ObjectNode contexts = root.putObject("pseudonym_contexts");
        pseudonymContext(contexts,"source",snapshot.sourceId()); pseudonymContext(contexts,"actor",snapshot.actorId());
        pseudonymContext(contexts,"account",snapshot.accountKey()); contexts.putNull("instance");
        return root;
    }
    private CreatedEvent serialize(ObjectNode root, String topic) {
        UUID id = UUID.fromString(root.path("event_id").asText());
        try { return new CreatedEvent(id, topic, mapper.writeValueAsString(root)); }
        catch (RuntimeException exception) { throw new IllegalStateException("HTTP telemetry serialization failed", exception); }
    }
    private static String method(String value) {
        if (value == null) return "OTHER";
        return switch (value.toUpperCase(Locale.ROOT)) {
            case "GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS" -> value.toUpperCase(Locale.ROOT);
            default -> "OTHER";
        };
    }
    private static String statusClass(int status) {
        return switch (status / 100) { case 1 -> "INFORMATIONAL"; case 2 -> "SUCCESS";
            case 3 -> "REDIRECTION"; case 4 -> "CLIENT_ERROR"; case 5 -> "SERVER_ERROR"; default -> null; };
    }
    private static void verifyEpoch(PseudonymIdentifier id, TelemetryV2Properties.DomainKey expected, String domain) {
        if (id != null && (!id.keyVersion().equals(expected.version()) || !id.keyEpoch().equals(expected.epoch())))
            throw new IllegalStateException("pseudonym epoch mismatch: " + domain);
    }
    private static String value(PseudonymIdentifier id) { return id == null ? null : id.value(); }
    private static void pseudonymContext(ObjectNode parent, String name, PseudonymIdentifier id) {
        if (id == null) { parent.putNull(name); return; }
        ObjectNode node=parent.putObject(name); node.put("key_version",id.keyVersion()); node.put("key_epoch",id.keyEpoch());
    }
    private static void nullable(ObjectNode node,String name,Object value) {
        if(value==null)node.putNull(name);else node.put(name,value.toString());
    }
    record CreatedEvent(UUID eventId, String topic, String payload) {}
}
