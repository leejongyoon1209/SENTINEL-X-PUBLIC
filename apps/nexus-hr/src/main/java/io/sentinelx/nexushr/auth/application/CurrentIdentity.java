package io.sentinelx.nexushr.auth.application;

import io.sentinelx.nexushr.user.UserRole;
import java.util.UUID;

public record CurrentIdentity(UUID userId, UUID tenantId, String email, UserRole role) {}
