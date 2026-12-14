package io.sentinelx.collector.telemetry;

public enum Availability {
    OBSERVED,
    OBSERVED_EMPTY,
    NOT_INSTRUMENTED,
    NOT_APPLICABLE,
    FAILED_COLLECTION,
    CENSORED_BY_CONTROL,
    LATE_OR_DROPPED,
    UNKNOWN
}
