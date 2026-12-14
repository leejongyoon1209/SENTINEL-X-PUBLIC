package io.sentinelx.nexushr.auth.security;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

final class RequiredJwtClaimsValidator implements OAuth2TokenValidator<Jwt> {
    private final String audience;

    RequiredJwtClaimsValidator(String audience) {
        this.audience = audience;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        List<String> required = List.of("sub", "tenant_id", "role", "session_id", "jti");
        boolean missing = required.stream().anyMatch(name -> jwt.getClaim(name) == null);
        boolean wrongAudience = jwt.getAudience() == null || !jwt.getAudience().contains(audience);
        boolean malformedContext = !missing && (!isUuid(jwt.getSubject())
                || !isUuid(jwt.getClaimAsString("tenant_id"))
                || !isUuid(jwt.getClaimAsString("session_id"))
                || !Set.of("EMPLOYEE", "MANAGER", "HR_ADMIN", "SYSTEM_ADMIN")
                        .contains(jwt.getClaimAsString("role"))
                || jwt.getId() == null
                || jwt.getId().isBlank());
        if (missing || wrongAudience || malformedContext) {
            return OAuth2TokenValidatorResult.failure(
                    new OAuth2Error("invalid_token", "Required token claims are invalid", null));
        }
        return OAuth2TokenValidatorResult.success();
    }

    private boolean isUuid(String value) {
        try {
            UUID.fromString(value);
            return true;
        } catch (RuntimeException exception) {
            return false;
        }
    }
}
