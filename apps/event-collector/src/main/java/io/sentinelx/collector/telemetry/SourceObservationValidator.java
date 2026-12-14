package io.sentinelx.collector.telemetry;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

public final class SourceObservationValidator {
    private static final Set<String> ROOT_FIELDS = Set.of("source_schema_name", "source_schema_version",
            "telemetry_source", "event_id", "event_time", "capture_point", "availability", "correlation",
            "pseudonym_contexts", "payload");
    private static final Set<String> CORRELATION_FIELDS = Set.of("request_id", "trace_id", "tenant_id",
            "actor_id", "account_key", "session_id", "source_id", "service_id", "operation_id", "instance_id");
    private static final Set<String> CONTEXT_FIELDS = Set.of("source", "actor", "account", "instance");
    private static final Set<String> KEY_FIELDS = Set.of("key_version", "key_epoch");
    private static final Pattern REQUEST_ID = Pattern.compile("^[0-9a-f]{32}$");
    private static final Pattern PSEUDONYM = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern CONTROLLED = Pattern.compile("^[A-Z][A-Z0-9_]{0,63}$");
    private static final Pattern SERVICE = Pattern.compile("^[a-z][a-z0-9-]{0,63}$");
    private static final Pattern KEY_PART = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Pattern UTC = Pattern.compile(
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{6}Z$");
    private static final DateTimeFormatter UTC_FORMATTER =
            new DateTimeFormatterBuilder().appendInstant(6).toFormatter();

    private final ObjectMapper mapper;

    public SourceObservationValidator(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    public SourceObservation parse(byte[] bytes) {
        try {
            JsonNode parsed = mapper.readTree(bytes);
            if (parsed == null || !parsed.isObject()) reject("ROOT_NOT_OBJECT", "$");
            ObjectNode root = (ObjectNode) parsed;
            exactFields(root, ROOT_FIELDS, "$");
            rejectFloats(root, "$");

            TelemetrySource source = enumValue(TelemetrySource.class, text(root, "telemetry_source", "$"),
                    "UNKNOWN_TELEMETRY_SOURCE", "$.telemetry_source");
            SourceSchema schema = SourceSchema.forSource(source);
            constant(root, "source_schema_name", schema.schemaName(), "UNKNOWN_SOURCE_SCHEMA");
            constant(root, "source_schema_version", SourceSchema.VERSION, "UNKNOWN_SOURCE_VERSION");
            UUID eventId = uuid(root, "event_id", "$.");
            Instant eventTime = utc(root, "event_time", "$.");
            CapturePoint capture = enumValue(CapturePoint.class, text(root, "capture_point", "$"),
                    "UNKNOWN_CAPTURE_POINT", "$.capture_point");
            if (!schema.capturePoints().contains(capture)) reject("SOURCE_CAPTURE_MISMATCH", "$.capture_point");
            Availability availability = enumValue(Availability.class, text(root, "availability", "$"),
                    "UNKNOWN_AVAILABILITY", "$.availability");
            ObjectNode correlation = object(root, "correlation", "$.");
            validateCorrelation(correlation);
            ObjectNode contexts = object(root, "pseudonym_contexts", "$.");
            validateContexts(contexts, correlation);
            ObjectNode payload = object(root, "payload", "$.");
            exactFields(payload, schema.payloadFields(), "$.payload");
            validatePayload(schema, payload, eventTime);
            return new SourceObservation(schema, eventId, eventTime, capture, availability, correlation, contexts,
                    payload, root, CanonicalJson.sha256(root));
        } catch (TelemetryValidationException exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw new TelemetryValidationException("MALFORMED_SOURCE_OBSERVATION", "$");
        }
    }

    private static void validateCorrelation(ObjectNode node) {
        exactFields(node, CORRELATION_FIELDS, "$.correlation");
        nullablePattern(node, "request_id", REQUEST_ID, "INVALID_REQUEST_ID");
        nullablePattern(node, "trace_id", REQUEST_ID, "INVALID_TRACE_ID");
        nullableUuid(node, "tenant_id");
        nullablePattern(node, "actor_id", PSEUDONYM, "INVALID_ACTOR_ID");
        nullablePattern(node, "account_key", PSEUDONYM, "INVALID_ACCOUNT_KEY");
        nullableUuid(node, "session_id");
        nullablePattern(node, "source_id", PSEUDONYM, "INVALID_SOURCE_ID");
        nullablePattern(node, "service_id", SERVICE, "INVALID_SERVICE_ID");
        nullableUuid(node, "operation_id");
        nullablePattern(node, "instance_id", PSEUDONYM, "INVALID_INSTANCE_ID");
    }

    private static void validateContexts(ObjectNode contexts, ObjectNode correlation) {
        exactFields(contexts, CONTEXT_FIELDS, "$.pseudonym_contexts");
        for (String purpose : CONTEXT_FIELDS) {
            JsonNode value = required(contexts, purpose, "$.pseudonym_contexts");
            if (!value.isNull()) {
                if (!value.isObject()) reject("INVALID_PSEUDONYM_CONTEXT", "$.pseudonym_contexts." + purpose);
                exactFields(value, KEY_FIELDS, "$.pseudonym_contexts." + purpose);
                for (String field : KEY_FIELDS) {
                    if (!KEY_PART.matcher(text(value, field, "$.pseudonym_contexts." + purpose)).matches()) {
                        reject("INVALID_PSEUDONYM_CONTEXT", "$.pseudonym_contexts." + purpose + "." + field);
                    }
                }
            }
        }
        requireContextPair(correlation, contexts, "source_id", "source");
        requireContextPair(correlation, contexts, "actor_id", "actor");
        requireContextPair(correlation, contexts, "account_key", "account");
        requireContextPair(correlation, contexts, "instance_id", "instance");
    }

    private static void requireContextPair(ObjectNode correlation, ObjectNode contexts, String id, String purpose) {
        if (correlation.get(id).isNull() != contexts.get(purpose).isNull()) {
            reject("PSEUDONYM_CONTEXT_MISMATCH", "$.pseudonym_contexts." + purpose);
        }
    }

    private static void validatePayload(SourceSchema schema, ObjectNode payload, Instant eventTime) {
        switch (schema) {
            case AUTH -> validateAuth(payload);
            case HTTP_REQUEST -> validateRequest(payload);
            case HTTP_RESPONSE -> validateResponse(payload);
            case APPLICATION -> validateApplication(payload);
            case DATABASE -> validateDatabase(payload);
            case SYSTEM_RESOURCE -> validateResource(payload, eventTime);
        }
    }

    private static void validateAuth(ObjectNode payload) {
        String type = allowedText(payload, "auth_event_type", Set.of("AUTHENTICATION_ATTEMPT",
                "AUTHENTICATION_SUCCESS", "AUTHENTICATION_FAILURE", "SESSION_CREATED", "TOKEN_ISSUED",
                "TOKEN_REFRESHED", "TOKEN_REVOKED"));
        String result = nullableAllowedText(payload, "auth_result", Set.of("SUCCESS", "FAILURE"));
        String failure = nullableAllowedText(payload, "failure_category", Set.of("BAD_CREDENTIALS",
                "ACCOUNT_NOT_ELIGIBLE", "TENANT_NOT_ELIGIBLE", "REQUEST_REJECTED", "UNKNOWN"));
        allowedText(payload, "auth_method", Set.of("PASSWORD", "REFRESH_TOKEN", "SESSION", "UNKNOWN"));
        nullableControlled(payload, "role");
        if (type.equals("AUTHENTICATION_SUCCESS") && (!"SUCCESS".equals(result) || failure != null))
            reject("INVALID_AUTH_SEMANTICS", "$.payload");
        if (type.equals("AUTHENTICATION_FAILURE") && (!"FAILURE".equals(result) || failure == null))
            reject("INVALID_AUTH_SEMANTICS", "$.payload");
        if (type.equals("AUTHENTICATION_ATTEMPT") && (result != null || failure != null))
            reject("INVALID_AUTH_SEMANTICS", "$.payload");
    }

    private static void validateRequest(ObjectNode payload) {
        allowedText(payload, "method", Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER"));
        String route = text(payload, "route_template", "$.payload");
        if (!route.startsWith("/") || route.contains("?") || route.length() > 256)
            reject("INVALID_ROUTE_TEMPLATE", "$.payload.route_template");
        nonnegative(payload, "request_bytes");
        constant(payload, "measurement_basis", "APP_CONSUMED_BYTES", "INVALID_MEASUREMENT_BASIS");
        bool(payload, "measurement_complete");
        String state = allowedText(payload, "parameter_parse_state",
                Set.of("OBSERVED", "NOT_APPLICABLE", "FAILED_COLLECTION"));
        JsonNode metadata = required(payload, "parameter_metadata", "$.payload");
        if (state.equals("OBSERVED")) {
            if (!metadata.isObject()) reject("INVALID_PARAMETER_METADATA", "$.payload.parameter_metadata");
            validateParameterMetadata((ObjectNode) metadata);
        } else if (!metadata.isNull()) {
            reject("INVALID_PARAMETER_METADATA", "$.payload.parameter_metadata");
        }
    }

    private static void validateParameterMetadata(ObjectNode metadata) {
        Set<String> fields = Set.of("count", "count_overflow", "non_empty_count", "min_length",
                "median_length", "max_length", "total_length", "total_length_overflow", "character_class_counts");
        exactFields(metadata, fields, "$.payload.parameter_metadata");
        bounded(metadata, "count", 64); bounded(metadata, "non_empty_count", 64);
        bounded(metadata, "min_length", 4096); bounded(metadata, "median_length", 4096);
        bounded(metadata, "max_length", 4096); bounded(metadata, "total_length", 65536);
        bool(metadata, "count_overflow"); bool(metadata, "total_length_overflow");
        ObjectNode classes = object(metadata, "character_class_counts", "$.payload.parameter_metadata.");
        exactFields(classes, Set.of("alpha", "digit", "whitespace", "symbol"),
                "$.payload.parameter_metadata.character_class_counts");
        for (String field : List.of("alpha", "digit", "whitespace", "symbol")) bounded(classes, field, 65536);
    }

    private static void validateResponse(ObjectNode payload) {
        nullableBounded(payload, "status_code", 100, 599);
        nullableAllowedText(payload, "status_class", Set.of("INFORMATIONAL", "SUCCESS", "REDIRECTION",
                "CLIENT_ERROR", "SERVER_ERROR"));
        nonnegative(payload, "response_bytes"); nonnegative(payload, "latency_micros");
        constant(payload, "measurement_basis", "APP_WRITTEN_BYTES", "INVALID_MEASUREMENT_BASIS");
        bool(payload, "measurement_complete");
        allowedText(payload, "completion_state", Set.of("COMPLETED", "TIMEOUT", "ABORTED", "EXCEPTION"));
        nullableControlled(payload, "error_category");
    }

    private static void validateApplication(ObjectNode payload) {
        controlled(payload, "action"); controlled(payload, "resource_class");
        allowedText(payload, "authorization_outcome", Set.of("ALLOWED", "DENIED", "NOT_APPLICABLE", "UNKNOWN"));
        allowedText(payload, "business_outcome", Set.of("COMPLETED", "FAILED", "DENIED", "CANCELLED", "UNKNOWN"));
        nullableNonnegative(payload, "record_count"); nullableControlled(payload, "error_category");
    }

    private static void validateDatabase(ObjectNode payload) {
        allowedText(payload, "operation", Set.of("SELECT", "INSERT", "UPDATE", "DELETE", "OTHER"));
        String normalization = allowedText(payload, "normalization_status", Set.of("NORMALIZED", "FAILED", "NOT_APPLICABLE"));
        String version = nullableAllowedText(payload, "normalizer_version", Set.of("sql-normalization-v2.0.0"));
        String fingerprint = nullableText(payload, "query_fingerprint");
        if (fingerprint != null && !PSEUDONYM.matcher(fingerprint).matches())
            reject("INVALID_QUERY_FINGERPRINT", "$.payload.query_fingerprint");
        if (normalization.equals("NORMALIZED") != (version != null && fingerprint != null))
            reject("INVALID_NORMALIZATION_SEMANTICS", "$.payload");
        nullableControlled(payload, "resource_class");
        allowedText(payload, "db_outcome", Set.of("SUCCESS", "FAILURE", "TIMEOUT", "CANCELLED", "UNKNOWN"));
        nullableControlled(payload, "error_category"); nonnegative(payload, "latency_micros");
        nullableNonnegative(payload, "rows_affected"); nullableNonnegative(payload, "rows_returned");
        nullableAllowedText(payload, "transaction_outcome", Set.of("COMMITTED", "ROLLED_BACK", "NOT_OBSERVED"));
    }

    private static void validateResource(ObjectNode payload, Instant eventTime) {
        utc(payload, "sample_start", "$.payload.");
        Instant end = utc(payload, "sample_end", "$.payload.");
        if (!end.equals(eventTime)) reject("RESOURCE_EVENT_TIME_MISMATCH", "$.payload.sample_end");
        String revision = text(payload, "capacity_revision", "$.payload");
        if (!KEY_PART.matcher(revision).matches()) reject("INVALID_CAPACITY_REVISION", "$.payload.capacity_revision");
        ObjectNode metrics = object(payload, "metrics", "$.payload.");
        Set<String> metricFields = Set.of("cpu_ratio", "heap_used_bytes", "heap_capacity_bytes", "active_requests",
                "worker_busy", "worker_capacity", "db_pool_active", "db_pool_capacity", "db_pool_pending",
                "queue_depth", "queue_capacity", "active_connections");
        exactFields(metrics, metricFields, "$.payload.metrics");
        for (String field : metricFields) {
            JsonNode value = required(metrics, field, "$.payload.metrics");
            if (!value.isNull() && field.equals("cpu_ratio")) {
                if (!value.isTextual() || !value.asText().matches("^(0(\\.[0-9]{1,9})?|1(\\.0{1,9})?)$"))
                    reject("INVALID_RESOURCE_RATIO", "$.payload.metrics.cpu_ratio");
            } else if (!value.isNull() && (!value.isIntegralNumber() || value.longValue() < 0)) {
                reject("INVALID_RESOURCE_METRIC", "$.payload.metrics." + field);
            }
        }
        ObjectNode availability = object(payload, "metric_availability", "$.payload.");
        Set<String> availabilityFields = Set.of("cpu_ratio", "memory", "active_requests", "worker", "db_pool", "queue", "active_connections");
        exactFields(availability, availabilityFields, "$.payload.metric_availability");
        for (String field : availabilityFields) allowedText(availability, field,
                Set.of("OBSERVED", "NOT_INSTRUMENTED", "NOT_APPLICABLE", "FAILED_COLLECTION", "UNKNOWN"));
    }

    private static void rejectFloats(JsonNode node, String path) {
        if (node.isFloatingPointNumber()) reject("FLOAT_NOT_CANONICAL", path);
        if (node.isArray()) {
            int index = 0;
            for (JsonNode child : node) rejectFloats(child, path + "[" + index++ + "]");
        } else if (node.isObject()) {
            node.propertyNames().forEach(name -> rejectFloats(node.get(name), path + "." + name));
        }
    }

    private static void exactFields(JsonNode node, Set<String> expected, String path) {
        if (!node.isObject()) reject("EXPECTED_OBJECT", path);
        Set<String> actual = new HashSet<>(); node.propertyNames().forEach(actual::add);
        if (!actual.equals(expected)) reject("UNSUPPORTED_OR_MISSING_FIELD", path);
    }

    private static JsonNode required(JsonNode root, String field, String path) {
        JsonNode value = root.get(field);
        if (value == null) reject("MISSING_FIELD", path + field);
        return value;
    }

    private static String text(JsonNode root, String field, String path) {
        JsonNode value = required(root, field, path);
        if (!value.isTextual() || value.asText().isBlank()) reject("EXPECTED_TEXT", path + field);
        return value.asText();
    }

    private static String nullableText(JsonNode root, String field) {
        JsonNode value = required(root, field, "$.payload.");
        if (value.isNull()) return null;
        if (!value.isTextual() || value.asText().isBlank()) reject("EXPECTED_TEXT_OR_NULL", "$.payload." + field);
        return value.asText();
    }

    private static void constant(JsonNode root, String field, String expected, String code) {
        if (!expected.equals(text(root, field, "$"))) reject(code, "$." + field);
    }

    private static ObjectNode object(JsonNode root, String field, String path) {
        JsonNode value = required(root, field, path);
        if (!value.isObject()) reject("EXPECTED_OBJECT", path + field);
        return (ObjectNode) value;
    }

    private static UUID uuid(JsonNode root, String field, String path) {
        try { return UUID.fromString(text(root, field, path)); }
        catch (IllegalArgumentException exception) { reject("INVALID_UUID", path + field); return null; }
    }

    private static void nullableUuid(JsonNode root, String field) {
        JsonNode value = required(root, field, "$.correlation.");
        if (!value.isNull()) uuid(root, field, "$.correlation.");
    }

    private static Instant utc(JsonNode root, String field, String path) {
        String value = text(root, field, path);
        if (!UTC.matcher(value).matches()) reject("INVALID_UTC_TIMESTAMP", path + field);
        try {
            Instant parsed = Instant.parse(value);
            if (!UTC_FORMATTER.format(parsed).equals(value)) reject("NONCANONICAL_UTC_TIMESTAMP", path + field);
            return parsed;
        } catch (RuntimeException exception) {
            reject("INVALID_UTC_TIMESTAMP", path + field); return null;
        }
    }

    private static <T extends Enum<T>> T enumValue(Class<T> type, String value, String code, String path) {
        try { return Enum.valueOf(type, value); }
        catch (IllegalArgumentException exception) { reject(code, path); return null; }
    }

    private static String allowedText(JsonNode root, String field, Set<String> allowed) {
        String value = text(root, field, "$.payload.");
        if (!allowed.contains(value)) reject("UNSUPPORTED_VALUE", "$.payload." + field);
        return value;
    }

    private static String nullableAllowedText(JsonNode root, String field, Set<String> allowed) {
        String value = nullableText(root, field);
        if (value != null && !allowed.contains(value)) reject("UNSUPPORTED_VALUE", "$.payload." + field);
        return value;
    }

    private static void nullablePattern(JsonNode root, String field, Pattern pattern, String code) {
        JsonNode value = required(root, field, "$.correlation.");
        if (!value.isNull() && (!value.isTextual() || !pattern.matcher(value.asText()).matches()))
            reject(code, "$.correlation." + field);
    }

    private static void controlled(JsonNode root, String field) {
        if (!CONTROLLED.matcher(text(root, field, "$.payload.")).matches())
            reject("INVALID_CONTROLLED_VALUE", "$.payload." + field);
    }

    private static void nullableControlled(JsonNode root, String field) {
        String value = nullableText(root, field);
        if (value != null && !CONTROLLED.matcher(value).matches())
            reject("INVALID_CONTROLLED_VALUE", "$.payload." + field);
    }

    private static void bool(JsonNode root, String field) {
        if (!required(root, field, "$.payload.").isBoolean()) reject("EXPECTED_BOOLEAN", "$.payload." + field);
    }

    private static long nonnegative(JsonNode root, String field) {
        JsonNode value = required(root, field, "$.payload.");
        if (!value.isIntegralNumber() || value.longValue() < 0) reject("EXPECTED_NONNEGATIVE_INTEGER", "$.payload." + field);
        return value.longValue();
    }

    private static void nullableNonnegative(JsonNode root, String field) {
        JsonNode value = required(root, field, "$.payload.");
        if (!value.isNull()) nonnegative(root, field);
    }

    private static void bounded(JsonNode root, String field, long maximum) {
        long value = nonnegative(root, field);
        if (value > maximum) reject("INTEGER_OUT_OF_RANGE", "$.payload." + field);
    }

    private static void nullableBounded(JsonNode root, String field, long minimum, long maximum) {
        JsonNode value = required(root, field, "$.payload.");
        if (!value.isNull() && (!value.isIntegralNumber() || value.longValue() < minimum || value.longValue() > maximum))
            reject("INTEGER_OUT_OF_RANGE", "$.payload." + field);
    }

    private static void reject(String code, String path) {
        throw new TelemetryValidationException(code, path);
    }
}
