package io.sentinelx.collector.telemetry;

import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

public enum SourceSchema {
    AUTH(TelemetrySource.AUTH, "sentinel.telemetry.source.auth", "sentinel.telemetry.v2.auth",
            EnumSet.of(CapturePoint.AUTHENTICATION_SERVICE),
            Set.of("auth_event_type", "auth_result", "failure_category", "auth_method", "role")),
    HTTP_REQUEST(TelemetrySource.HTTP_REQUEST, "sentinel.telemetry.source.http-request",
            "sentinel.telemetry.v2.http-request", EnumSet.of(CapturePoint.EDGE_INGRESS, CapturePoint.APP_INGRESS),
            Set.of("method", "route_template", "request_bytes", "measurement_basis", "measurement_complete",
                    "parameter_parse_state", "parameter_metadata")),
    HTTP_RESPONSE(TelemetrySource.HTTP_RESPONSE, "sentinel.telemetry.source.http-response",
            "sentinel.telemetry.v2.http-response", EnumSet.of(CapturePoint.APP_EGRESS, CapturePoint.EDGE_EGRESS),
            Set.of("status_code", "status_class", "response_bytes", "measurement_basis", "measurement_complete",
                    "latency_micros", "completion_state", "error_category")),
    APPLICATION(TelemetrySource.APPLICATION, "sentinel.telemetry.source.application",
            "sentinel.telemetry.v2.application", EnumSet.of(CapturePoint.APPLICATION_SERVICE),
            Set.of("action", "resource_class", "authorization_outcome", "business_outcome", "record_count",
                    "error_category")),
    DATABASE(TelemetrySource.DATABASE, "sentinel.telemetry.source.database", "sentinel.telemetry.v2.database",
            EnumSet.of(CapturePoint.JDBC_EXECUTION),
            Set.of("operation", "normalization_status", "normalizer_version", "query_fingerprint",
                    "resource_class", "db_outcome", "error_category", "latency_micros", "rows_affected",
                    "rows_returned", "transaction_outcome")),
    SYSTEM_RESOURCE(TelemetrySource.SYSTEM_RESOURCE, "sentinel.telemetry.source.system-resource",
            "sentinel.telemetry.v2.system-resource", EnumSet.of(CapturePoint.SERVICE_RESOURCE_SAMPLER),
            Set.of("sample_start", "sample_end", "capacity_revision", "metrics", "metric_availability"));

    public static final String VERSION = "2.0.0";
    private static final Map<TelemetrySource, SourceSchema> BY_SOURCE = Map.of(
            TelemetrySource.AUTH, AUTH,
            TelemetrySource.HTTP_REQUEST, HTTP_REQUEST,
            TelemetrySource.HTTP_RESPONSE, HTTP_RESPONSE,
            TelemetrySource.APPLICATION, APPLICATION,
            TelemetrySource.DATABASE, DATABASE,
            TelemetrySource.SYSTEM_RESOURCE, SYSTEM_RESOURCE);

    private final TelemetrySource source;
    private final String schemaName;
    private final String topic;
    private final Set<CapturePoint> capturePoints;
    private final Set<String> payloadFields;

    SourceSchema(TelemetrySource source, String schemaName, String topic, Set<CapturePoint> capturePoints,
            Set<String> payloadFields) {
        this.source = source;
        this.schemaName = schemaName;
        this.topic = topic;
        this.capturePoints = Set.copyOf(capturePoints);
        this.payloadFields = Set.copyOf(payloadFields);
    }

    public TelemetrySource source() { return source; }
    public String schemaName() { return schemaName; }
    public String topic() { return topic; }
    public Set<CapturePoint> capturePoints() { return capturePoints; }
    public Set<String> payloadFields() { return payloadFields; }

    public static SourceSchema forSource(TelemetrySource source) {
        return BY_SOURCE.get(source);
    }
}
