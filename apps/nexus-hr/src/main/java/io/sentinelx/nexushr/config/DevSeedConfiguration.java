package io.sentinelx.nexushr.config;

import io.sentinelx.nexushr.tenant.Tenant;
import io.sentinelx.nexushr.tenant.TenantRepository;
import io.sentinelx.nexushr.tenant.TenantStatus;
import io.sentinelx.nexushr.user.AccountStatus;
import io.sentinelx.nexushr.user.NexusUser;
import io.sentinelx.nexushr.user.NexusUserRepository;
import io.sentinelx.nexushr.user.UserRole;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(DevSeedProperties.class)
public class DevSeedConfiguration {
    @Bean
    ApplicationRunner syntheticDevelopmentIdentity(
            DevSeedProperties properties,
            TenantRepository tenants,
            NexusUserRepository users,
            PasswordEncoder passwordEncoder,
            TransactionTemplate transactions) {
        return arguments -> {
            if (!properties.enabled()) {
                return;
            }
            if (properties.password() == null || properties.password().isBlank()) {
                throw new IllegalStateException("NEXUS_DEV_PASSWORD is required when the synthetic development seed is enabled");
            }
            transactions.executeWithoutResult(status -> {
                Tenant tenant = tenants.findByTenantKey(Tenant.normalizeKey(properties.tenantKey()))
                        .orElseGet(() -> tenants.save(Tenant.create(
                                properties.tenantKey(), "ACME Synthetic Research Tenant", TenantStatus.ACTIVE)));
                String email = NexusUser.normalizeEmail(properties.email());
                if (users.findByTenantIdAndNormalizedEmail(tenant.getId(), email).isEmpty()) {
                    users.save(NexusUser.create(tenant, email, passwordEncoder.encode(properties.password()),
                            UserRole.HR_ADMIN, AccountStatus.ACTIVE));
                }
            });
        };
    }
}
