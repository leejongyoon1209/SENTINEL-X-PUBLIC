package io.sentinelx.nexushr.session;

import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface TokenSessionRepository extends JpaRepository<TokenSession, UUID> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select s from TokenSession s join fetch s.tenant join fetch s.user where s.refreshTokenHash = :hash")
    Optional<TokenSession> findByRefreshTokenHashForUpdate(@Param("hash") String hash);

    Optional<TokenSession> findByTenantIdAndId(UUID tenantId, UUID id);
}
