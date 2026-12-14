package io.sentinelx.nexushr.auth.api;

import io.sentinelx.nexushr.auth.application.AuthenticationService;
import io.sentinelx.nexushr.auth.telemetry.ClientAddressResolver;
import io.sentinelx.nexushr.auth.security.RequestCorrelationFilter;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final AuthenticationService authenticationService;
    private final ClientAddressResolver clientAddressResolver;

    public AuthController(AuthenticationService authenticationService, ClientAddressResolver clientAddressResolver) {
        this.authenticationService = authenticationService;
        this.clientAddressResolver = clientAddressResolver;
    }

    @PostMapping("/login")
    TokenResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest servletRequest) {
        return TokenResponse.from(authenticationService.login(
                request.tenant(), request.email(), request.password(), requestId(servletRequest),
                clientAddressResolver.resolve(servletRequest), telemetryContext(servletRequest)));
    }

    @PostMapping("/refresh")
    TokenResponse refresh(@Valid @RequestBody RefreshRequest request, HttpServletRequest servletRequest) {
        return TokenResponse.from(authenticationService.refresh(
                request.refreshToken(), requestId(servletRequest), telemetryContext(servletRequest)));
    }

    @PostMapping("/logout")
    ResponseEntity<Void> logout(@Valid @RequestBody LogoutRequest request, HttpServletRequest servletRequest) {
        authenticationService.logout(
                request.refreshToken(), requestId(servletRequest), telemetryContext(servletRequest));
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/me")
    MeResponse me(@AuthenticationPrincipal Jwt jwt) {
        return MeResponse.from(authenticationService.currentIdentity(jwt));
    }

    private String requestId(HttpServletRequest request) {
        return String.valueOf(request.getAttribute(RequestCorrelationFilter.REQUEST_ID_ATTRIBUTE));
    }

    private RequestTelemetryContext telemetryContext(HttpServletRequest request) {
        Object value = request.getAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE);
        if (value instanceof RequestTelemetryContext context) return context;
        throw new IllegalStateException("trusted request telemetry context is unavailable");
    }
}
