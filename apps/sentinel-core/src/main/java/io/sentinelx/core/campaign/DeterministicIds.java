package io.sentinelx.core.campaign;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.UUID;

public final class DeterministicIds {
    static final UUID CAMPAIGN_NAMESPACE = UUID.fromString("c85261f3-d0c2-5c7d-9344-3f65cf681fad");
    static final UUID CAMPAIGN_EVENT_NAMESPACE = UUID.fromString("da2f57be-17da-5a88-adc4-f0d6356bfc73");

    private DeterministicIds() {}

    public static UUID campaignId(UUID tenantId, AttackFamily family, UUID anchorDetectionId) {
        String canonical = tenantId + ":" + family + ":" + anchorDetectionId + ":campaign:v1";
        return uuid5(CAMPAIGN_NAMESPACE, canonical);
    }

    public static UUID campaignEventId(UUID campaignId, long revision, CampaignAction action) {
        String canonical = campaignId + ":" + revision + ":" + action + ":campaign-event:v1";
        return uuid5(CAMPAIGN_EVENT_NAMESPACE, canonical);
    }

    public static UUID uuid5(UUID namespace, String name) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(ByteBuffer.allocate(16)
                    .putLong(namespace.getMostSignificantBits())
                    .putLong(namespace.getLeastSignificantBits())
                    .array());
            byte[] digest = sha1.digest(name.getBytes(StandardCharsets.UTF_8));
            digest[6] = (byte) ((digest[6] & 0x0f) | 0x50);
            digest[8] = (byte) ((digest[8] & 0x3f) | 0x80);
            ByteBuffer bytes = ByteBuffer.wrap(digest);
            return new UUID(bytes.getLong(), bytes.getLong());
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-1 is required for UUIDv5", exception);
        }
    }
}
