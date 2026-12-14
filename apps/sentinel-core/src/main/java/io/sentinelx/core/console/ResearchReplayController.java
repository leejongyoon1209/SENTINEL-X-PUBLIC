package io.sentinelx.core.console;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** Immutable research result replay. It never invokes detection, campaign, risk, or response services. */
@RestController
@ConditionalOnProperty(name = "sentinel.console.research-replay.enabled", havingValue = "true")
@RequestMapping("/api/security/research-replays")
public class ResearchReplayController {
    private static final String SNAPSHOT_SHA256 =
            "718020b6ab683381c566690f9721c36255398fa552c3f42ade58a79a6347867d";
    private final JsonNode snapshot;
    private final String allowedTenant;

    public ResearchReplayController(ObjectMapper mapper,
            @Value("${sentinel.console.research-replay.tenant-id:}") String allowedTenant) {
        this.allowedTenant = allowedTenant;
        try (var stream = new ClassPathResource("research/replay-n-r2.json").getInputStream()) {
            byte[] bytes = stream.readAllBytes();
            String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
            if (!SNAPSHOT_SHA256.equals(actual)) {
                throw new IllegalStateException("RESEARCH_REPLAY_SNAPSHOT_PIN_MISMATCH");
            }
            snapshot = mapper.readTree(bytes);
            if (!"SAVED_RESEARCH_REPLAY".equals(snapshot.path("mode").asText())
                    || snapshot.path("operationalAuthority").asBoolean(true)
                    || snapshot.path("arms").size() != 13) {
                throw new IllegalStateException("RESEARCH_REPLAY_READ_ONLY_SCHEMA_INVALID");
            }
        } catch (IOException | NoSuchAlgorithmException ex) {
            throw new IllegalStateException("RESEARCH_REPLAY_SNAPSHOT_UNAVAILABLE", ex);
        }
    }

    @GetMapping
    public List<JsonNode> list(@AuthenticationPrincipal Jwt jwt) {
        requireTenant(jwt);
        return List.of(snapshot.deepCopy());
    }

    @GetMapping("/{caseId}")
    public JsonNode one(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID caseId) {
        requireTenant(jwt);
        if (!caseId.toString().equals(snapshot.path("caseId").asText())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return snapshot.deepCopy();
    }

    private void requireTenant(Jwt jwt) {
        String claim = jwt == null ? null : jwt.getClaimAsString("tenant_id");
        if (allowedTenant.isBlank() || !allowedTenant.equals(claim)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }
}
