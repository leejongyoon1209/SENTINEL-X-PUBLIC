package io.sentinelx.collector.telemetry;

import java.nio.file.Path;

public record IngestResult(Status status, String code, Path evidencePath) {
    public enum Status { ACCEPTED, DUPLICATE, CONFLICT, QUARANTINED }
}
