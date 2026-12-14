package io.sentinelx.core.campaign;

public enum Severity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL;

    public static Severity fromRisk(int risk) {
        if (risk < 30) return LOW;
        if (risk < 50) return MEDIUM;
        if (risk < 75) return HIGH;
        return CRITICAL;
    }
}
