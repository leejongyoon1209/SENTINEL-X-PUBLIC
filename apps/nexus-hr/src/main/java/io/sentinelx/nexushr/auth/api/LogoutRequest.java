package io.sentinelx.nexushr.auth.api;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record LogoutRequest(@NotBlank @Size(max = 512) String refreshToken) {
    @Override
    public String toString() { return "LogoutRequest[refreshToken=[REDACTED]]"; }
}
