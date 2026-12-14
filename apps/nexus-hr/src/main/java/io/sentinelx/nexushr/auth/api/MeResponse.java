package io.sentinelx.nexushr.auth.api;

import io.sentinelx.nexushr.auth.application.CurrentIdentity;
import java.util.UUID;

public record MeResponse(UUID userId, UUID tenantId, String email, String role) {
    static MeResponse from(CurrentIdentity identity) {
        return new MeResponse(identity.userId(), identity.tenantId(), identity.email(), identity.role().name());
    }
}
