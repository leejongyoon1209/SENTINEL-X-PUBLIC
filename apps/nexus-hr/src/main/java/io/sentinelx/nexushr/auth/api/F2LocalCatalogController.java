package io.sentinelx.nexushr.auth.api;

import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryEmitter;
import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryOperation;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextHolder;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Read-only synthetic catalog; absent from every ordinary runtime profile. */
@RestController
@Profile("f2-local-lab")
@ConditionalOnProperty(name = "sentinel.research.f2.local-catalog.enabled", havingValue = "true")
@RequestMapping("/api/v1/lab/f2")
public final class F2LocalCatalogController {
    private static final Set<String> IDS = Set.of("s1", "s2", "s3", "s4");
    private final ApplicationTelemetryEmitter telemetry;
    private final UUID tenant;
    private final String role;

    public F2LocalCatalogController(ApplicationTelemetryEmitter telemetry,
            @Value("${sentinel.research.f2.local-catalog.tenant-id:}") String tenantId,
            @Value("${sentinel.research.f2.local-catalog.role:}") String role) {
        this.telemetry = telemetry;
        this.tenant = UUID.fromString(tenantId); // Missing or malformed scope fails startup.
        if (!Set.of("EMPLOYEE", "MANAGER", "HR_ADMIN", "SYSTEM_ADMIN").contains(role))
            throw new IllegalArgumentException("F2_LOCAL_CATALOG_ROLE_REQUIRED");
        this.role = role;
    }

    @GetMapping("/index")
    Map<String, Object> index(@AuthenticationPrincipal Jwt actor, HttpServletRequest request) {
        return read(actor, () -> {
            onlyParameters(request, Set.of());
            return Map.of("synthetic", true, "version", 1, "sections", 3,
                    "routes", List.of("guides", "records", "records/{recordId}"));
        });
    }

    @GetMapping("/guides")
    Map<String, Object> guides(@AuthenticationPrincipal Jwt actor, HttpServletRequest request) {
        return read(actor, () -> {
            onlyParameters(request, Set.of());
            return Map.of("synthetic", true, "guides", List.of("overview", "usage"));
        });
    }

    @GetMapping("/records")
    Map<String, Object> records(@AuthenticationPrincipal Jwt actor,
            @RequestParam(defaultValue = "all") String kind,
            @RequestParam(defaultValue = "1") int page, HttpServletRequest request) {
        return read(actor, () -> {
            onlyParameters(request, Set.of("kind", "page"));
            if (!Set.of("all", "policy", "benefit").contains(kind) || page < 1 || page > 2)
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unsupported catalog filter");
            List<String> ids = switch (kind) {
                case "policy" -> List.of("s1", "s2");
                case "benefit" -> List.of("s3", "s4");
                default -> List.of("s1", "s2", "s3", "s4");
            };
            return Map.of("synthetic", true, "page", page,
                    "records", page == 1 ? ids.subList(0, Math.min(2, ids.size()))
                            : ids.subList(Math.min(2, ids.size()), ids.size()));
        });
    }

    @GetMapping("/records/{recordId}")
    Map<String, Object> record(@AuthenticationPrincipal Jwt actor, @PathVariable String recordId,
            HttpServletRequest request) {
        return read(actor, () -> {
            onlyParameters(request, Set.of());
            if (!IDS.contains(recordId)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            return Map.of("synthetic", true, "record", recordId, "category",
                    Set.of("s1", "s2").contains(recordId) ? "policy" : "benefit");
        });
    }

    private static void onlyParameters(HttpServletRequest request, Set<String> allowed) {
        var parameters = request.getParameterMap();
        if (!allowed.containsAll(parameters.keySet())
                || parameters.values().stream().anyMatch(values -> values.length != 1))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unsupported catalog parameter");
    }

    private <T> T read(Jwt actor, Supplier<T> operation) {
        ApplicationTelemetryOperation observation = telemetry.localCatalogRead();
        try {
            if (actor == null || !tenant.toString().equals(actor.getClaimAsString("tenant_id"))
                    || !role.equals(actor.getClaimAsString("role"))) {
                observation.policyDenied();
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "catalog scope unavailable");
            }
            // The verified JWT tenant is the application observation used by the
            // HTTP event factory. The research binding alone is evidence fallback.
            RequestTelemetryContextHolder.current().ifPresent(context -> context.enrichTenant(tenant));
            T result = operation.get();
            observation.completed();
            return result;
        } catch (RuntimeException exception) {
            observation.applicationError();
            throw exception;
        }
    }
}
