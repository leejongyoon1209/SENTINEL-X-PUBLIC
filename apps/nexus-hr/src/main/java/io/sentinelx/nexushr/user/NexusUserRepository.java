package io.sentinelx.nexushr.user;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface NexusUserRepository extends JpaRepository<NexusUser, UUID> {
    Optional<NexusUser> findByTenantIdAndNormalizedEmail(UUID tenantId, String normalizedEmail);
    Optional<NexusUser> findByTenantIdAndId(UUID tenantId, UUID id);
}
