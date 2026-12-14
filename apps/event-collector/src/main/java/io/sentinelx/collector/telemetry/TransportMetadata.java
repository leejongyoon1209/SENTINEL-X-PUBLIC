package io.sentinelx.collector.telemetry;

public record TransportMetadata(String topic, Integer partition, Long offset) {
    public static TransportMetadata replay() {
        return new TransportMetadata(null, null, null);
    }
}
