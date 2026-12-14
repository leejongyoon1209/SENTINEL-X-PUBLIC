package io.sentinelx.collector.telemetry;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

public final class CanonicalEnvelopeValidator {
    private static final Set<String> FIELDS = Set.of("canonical_schema_name", "canonical_schema_version",
            "collection_run_id", "source_schema_name", "source_schema_version", "telemetry_source", "event_id",
            "event_time", "ingest_time", "capture_point", "availability", "correlation", "pseudonym_contexts",
            "source_payload", "source_payload_sha256", "provenance");
    private static final Set<String> PROVENANCE_FIELDS = Set.of("topic", "partition", "offset", "collector_version");
    private static final Pattern HASH = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern UTC = Pattern.compile(
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{6}Z$");
    private static final DateTimeFormatter UTC_FORMATTER =
            new DateTimeFormatterBuilder().appendInstant(6).toFormatter();

    private final ObjectMapper mapper;
    private final SourceObservationValidator sourceValidator;

    public CanonicalEnvelopeValidator(ObjectMapper mapper) {
        this.mapper = mapper;
        this.sourceValidator = new SourceObservationValidator(mapper);
    }

    public CanonicalTelemetryEvent parse(byte[] canonicalBytes) {
        try {
            JsonNode parsed = mapper.readTree(canonicalBytes);
            if (parsed == null || !parsed.isObject()) reject("CANONICAL_ROOT_NOT_OBJECT", "$");
            ObjectNode root = (ObjectNode) parsed;
            exact(root, FIELDS, "$");
            constant(root, "canonical_schema_name", TelemetryCanonicalizer.CANONICAL_SCHEMA_NAME,
                    "UNKNOWN_CANONICAL_SCHEMA");
            constant(root, "canonical_schema_version", TelemetryCanonicalizer.CANONICAL_SCHEMA_VERSION,
                    "UNKNOWN_CANONICAL_VERSION");
            UUID runId = uuid(root, "collection_run_id");
            TelemetrySource source = enumValue(TelemetrySource.class, text(root, "telemetry_source"),
                    "UNKNOWN_TELEMETRY_SOURCE", "$.telemetry_source");
            SourceSchema schema = SourceSchema.forSource(source);
            constant(root, "source_schema_name", schema.schemaName(), "SOURCE_PAYLOAD_MISMATCH");
            constant(root, "source_schema_version", SourceSchema.VERSION, "UNKNOWN_SOURCE_VERSION");

            ObjectNode sourceDocument = mapper.createObjectNode();
            for (String field : Set.of("source_schema_name", "source_schema_version", "telemetry_source", "event_id",
                    "event_time", "capture_point", "availability", "correlation", "pseudonym_contexts")) {
                sourceDocument.set(field, root.get(field).deepCopy());
            }
            sourceDocument.set("payload", root.get("source_payload").deepCopy());
            SourceObservation observation = sourceValidator.parse(CanonicalJson.bytes(sourceDocument));
            String payloadHash = text(root, "source_payload_sha256");
            if (!HASH.matcher(payloadHash).matches() || !payloadHash.equals(observation.sourcePayloadSha256()))
                reject("SOURCE_PAYLOAD_HASH_MISMATCH", "$.source_payload_sha256");
            Instant ingest = utc(root, "ingest_time");
            ObjectNode provenance = object(root, "provenance");
            exact(provenance, PROVENANCE_FIELDS, "$.provenance");
            constant(provenance, "collector_version", TelemetryCanonicalizer.COLLECTOR_VERSION,
                    "UNKNOWN_COLLECTOR_VERSION");
            nullableText(provenance, "topic"); nullableNonnegative(provenance, "partition"); nullableNonnegative(provenance, "offset");
            byte[] normalized = CanonicalJson.bytes(root);
            return new CanonicalTelemetryEvent(runId, source, observation.eventId(), observation.eventTime(), ingest,
                    payloadHash, root, normalized, CanonicalJson.sha256(normalized));
        } catch (TelemetryValidationException exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw new TelemetryValidationException("MALFORMED_CANONICAL_ENVELOPE", "$");
        }
    }

    private static void exact(JsonNode node, Set<String> fields, String path) {
        if (!node.isObject()) reject("EXPECTED_OBJECT", path);
        Set<String> actual = new HashSet<>(); node.propertyNames().forEach(actual::add);
        if (!actual.equals(fields)) reject("UNSUPPORTED_OR_MISSING_FIELD", path);
    }
    private static ObjectNode object(JsonNode root, String field) {
        JsonNode value = root.get(field); if (value == null || !value.isObject()) reject("EXPECTED_OBJECT", "$." + field);
        return (ObjectNode) value;
    }
    private static String text(JsonNode root, String field) {
        JsonNode value = root.get(field); if (value == null || !value.isTextual() || value.asText().isBlank()) reject("EXPECTED_TEXT", "$." + field);
        return value.asText();
    }
    private static void constant(JsonNode root, String field, String expected, String code) {
        if (!expected.equals(text(root, field))) reject(code, "$." + field);
    }
    private static UUID uuid(JsonNode root, String field) {
        try { return UUID.fromString(text(root, field)); }
        catch (IllegalArgumentException exception) { reject("INVALID_UUID", "$." + field); return null; }
    }
    private static Instant utc(JsonNode root, String field) {
        String value = text(root, field);
        if (!UTC.matcher(value).matches()) reject("INVALID_UTC_TIMESTAMP", "$." + field);
        try { Instant parsed = Instant.parse(value); if (!UTC_FORMATTER.format(parsed).equals(value)) reject("NONCANONICAL_UTC_TIMESTAMP", "$." + field); return parsed; }
        catch (RuntimeException exception) { reject("INVALID_UTC_TIMESTAMP", "$." + field); return null; }
    }
    private static void nullableText(JsonNode root, String field) {
        JsonNode value = root.get(field); if (value == null || (!value.isNull() && !value.isTextual())) reject("EXPECTED_TEXT_OR_NULL", "$." + field);
    }
    private static void nullableNonnegative(JsonNode root, String field) {
        JsonNode value = root.get(field); if (value == null || (!value.isNull() && (!value.isIntegralNumber() || value.longValue() < 0))) reject("EXPECTED_NONNEGATIVE_OR_NULL", "$." + field);
    }
    private static <T extends Enum<T>> T enumValue(Class<T> type, String value, String code, String path) {
        try { return Enum.valueOf(type, value); } catch (IllegalArgumentException exception) { reject(code, path); return null; }
    }
    private static void reject(String code, String path) { throw new TelemetryValidationException(code, path); }
}
