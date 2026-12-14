package io.sentinelx.collector.telemetry;

public enum CapturePoint {
    EDGE_INGRESS,
    APP_INGRESS,
    AUTHENTICATION_SERVICE,
    APPLICATION_SERVICE,
    JDBC_EXECUTION,
    APP_EGRESS,
    EDGE_EGRESS,
    SERVICE_RESOURCE_SAMPLER
}
