package io.sentinelx.core.console;

import static io.sentinelx.core.console.SecurityConsoleModels.*;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@Validated
@RestController
@ConditionalOnProperty(name = "sentinel.console.enabled", matchIfMissing = true)
@RequestMapping("/api/security")
public class SecurityConsoleController {
    private final SecurityConsoleService service;

    public SecurityConsoleController(SecurityConsoleService service) {
        this.service = service;
    }

    @GetMapping("/overview")
    Overview overview(@AuthenticationPrincipal Jwt jwt) {
        return service.overview(tenant(jwt));
    }

    @GetMapping("/campaigns")
    PageResponse<CampaignSummary> campaigns(
            @AuthenticationPrincipal Jwt jwt,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return service.campaigns(tenant(jwt), page, size);
    }

    @GetMapping("/campaigns/{campaignId}")
    CampaignDetail campaign(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID campaignId) {
        return service.campaign(tenant(jwt), campaignId);
    }

    @GetMapping("/campaigns/{campaignId}/detections")
    PageResponse<DetectionView> detections(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable UUID campaignId,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return service.detections(tenant(jwt), campaignId, page, size);
    }

    private static UUID tenant(Jwt jwt) {
        return UUID.fromString(jwt.getClaimAsString("tenant_id"));
    }
}
