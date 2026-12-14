package io.sentinelx.core.response;

public enum ResponseAction {
    ALERT_ONLY(0), TEMPORARY_RATE_LIMIT(1), STRICT_RATE_LIMIT(2);
    private final int strength;
    ResponseAction(int strength) { this.strength = strength; }
    public int strength() { return strength; }
}
