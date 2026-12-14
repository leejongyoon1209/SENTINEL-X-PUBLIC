package io.sentinelx.collector.telemetry;

public final class TelemetryValidationException extends RuntimeException {
    private final String code;
    private final String path;

    public TelemetryValidationException(String code, String path) {
        super(code + " at " + path);
        this.code = code;
        this.path = path;
    }

    public String code() { return code; }
    public String path() { return path; }
}
