package io.sentinelx.nexushr.auth.telemetry.v2;

import java.util.regex.Pattern;

public record PseudonymIdentifier(
        PseudonymDomain domain,
        String value,
        String keyVersion,
        String keyEpoch) {
    private static final Pattern HEX = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern METADATA = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    public PseudonymIdentifier {
        if (domain == null || value == null || !HEX.matcher(value).matches()
                || keyVersion == null || !METADATA.matcher(keyVersion).matches()
                || keyEpoch == null || !METADATA.matcher(keyEpoch).matches()) {
            throw new IllegalArgumentException("invalid pseudonym identifier metadata");
        }
    }

    @Override
    public String toString() {
        return "PseudonymIdentifier[domain=" + domain + ", keyVersion=" + keyVersion
                + ", keyEpoch=" + keyEpoch + "]";
    }
}
