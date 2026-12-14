package io.sentinelx.nexushr.auth.api;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record LoginRequest(
        @NotBlank @Size(max = 64) String tenant,
        @NotBlank @Email @Size(max = 320) String email,
        @NotBlank @Size(max = 256) String password) {
    @Override
    public String toString() {
        return "LoginRequest[tenant=" + tenant + ", email=" + email + ", password=[REDACTED]]";
    }
}
