package io.sentinelx.nexushr.auth.telemetry.v2;

interface PseudonymKeyProvider {
    boolean enabled();
    PseudonymKey key(PseudonymDomain domain);

    record PseudonymKey(byte[] bytes, String version, String epoch) {
        public PseudonymKey {
            bytes = bytes.clone();
        }

        @Override
        public byte[] bytes() {
            return bytes.clone();
        }

        @Override
        public String toString() {
            return "PseudonymKey[bytes=<redacted>, version=" + version + ", epoch=" + epoch + "]";
        }
    }
}
