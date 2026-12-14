package io.sentinelx.collector.telemetry;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

public final class CanonicalJson {
    private static final BigInteger MAX_SAFE = BigInteger.valueOf(9_007_199_254_740_991L);
    private static final ObjectMapper STRING_MAPPER = tools.jackson.databind.json.JsonMapper.builder().build();

    private CanonicalJson() {}

    public static byte[] bytes(JsonNode value) {
        return text(value).getBytes(StandardCharsets.UTF_8);
    }

    public static String text(JsonNode value) {
        if (value == null || value.isNull()) return "null";
        if (value.isBoolean()) return value.booleanValue() ? "true" : "false";
        if (value.isIntegralNumber()) {
            BigInteger number = value.bigIntegerValue();
            if (number.abs().compareTo(MAX_SAFE) > 0) {
                throw new TelemetryValidationException("UNSAFE_INTEGER", "$");
            }
            return number.toString();
        }
        if (value.isFloatingPointNumber()) {
            throw new TelemetryValidationException("FLOAT_NOT_CANONICAL", "$");
        }
        if (value.isTextual()) return STRING_MAPPER.writeValueAsString(value.asText());
        if (value.isArray()) {
            List<String> entries = new ArrayList<>();
            value.forEach(item -> entries.add(text(item)));
            return "[" + String.join(",", entries) + "]";
        }
        if (value.isObject()) {
            List<String> names = new ArrayList<>();
            value.propertyNames().forEach(names::add);
            names.sort(Comparator.naturalOrder());
            List<String> entries = new ArrayList<>();
            for (String name : names) {
                entries.add(STRING_MAPPER.writeValueAsString(name) + ":" + text(value.get(name)));
            }
            return "{" + String.join(",", entries) + "}";
        }
        throw new TelemetryValidationException("UNSUPPORTED_JSON_TYPE", "$");
    }

    public static String sha256(JsonNode value) {
        return sha256(bytes(value));
    }

    public static String sha256(byte[] value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is required by the Java runtime", exception);
        }
    }
}
