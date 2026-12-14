package io.sentinelx.core.console;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.method.annotation.AuthenticationPrincipalArgumentResolver;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ResearchReplayControllerTests {
    private static final String TENANT = "10000000-0000-0000-0000-000000000001";
    private static Jwt token(String tenant) {
        return Jwt.withTokenValue("test").header("alg", "none").claim("tenant_id", tenant).build();
    }

    @Test
    void servesOnlyThePinnedStoredCaseWithItsOriginalUnavailableArm() {
        var controller = new ResearchReplayController(new ObjectMapper(), TENANT);
        JsonNode replay = controller.list(token(TENANT)).getFirst();
        assertEquals("SAVED_RESEARCH_REPLAY", replay.path("mode").asText());
        assertFalse(replay.path("operationalAuthority").asBoolean());
        assertEquals("NONE_RESEARCH_ONLY", replay.path("responseLinkStatus").asText());
        assertEquals(13, replay.path("arms").size());
        int unavailable = 0;
        for (JsonNode arm : replay.path("arms")) {
            if ("UNAVAILABLE".equals(arm.path("alert").asText())) {
                unavailable++;
                assertEquals("transformer_base", arm.path("modelId").asText());
                assertEquals("interval_excess", arm.path("method").asText());
                assertEquals("NATIVE_QUANTILE_ORDER_INVALID_NO_SORT_OR_INTERPOLATION",
                        arm.path("unavailableReason").asText());
                assertEquals(true, arm.path("score").isNull());
            }
        }
        assertEquals(1, unavailable);
        assertEquals(replay, controller.one(token(TENANT), UUID.fromString(replay.path("caseId").asText())));
    }

    @Test
    void rejectsUnconfiguredTenantAndUnknownCase() {
        var controller = new ResearchReplayController(new ObjectMapper(), TENANT);
        assertThrows(ResponseStatusException.class, () -> controller.list(token(UUID.randomUUID().toString())));
        assertThrows(ResponseStatusException.class, () -> controller.one(token(TENANT), UUID.randomUUID()));
        var disabledTenant = new ResearchReplayController(new ObjectMapper(), "");
        assertThrows(ResponseStatusException.class, () -> disabledTenant.list(token(TENANT)));
    }

    @Test
    void httpRouteSerializesTheSamePinnedValuesForItsTenant() throws Exception {
        var controller = new ResearchReplayController(new ObjectMapper(), TENANT);
        var mvc = MockMvcBuilders.standaloneSetup(controller)
                .setCustomArgumentResolvers(new AuthenticationPrincipalArgumentResolver()).build();
        var token = token(TENANT);
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(token));
        try {
            mvc.perform(get("/api/security/research-replays/1ccc6a6c-584d-4fbb-a7b0-a87898556512"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.caseLabel").value("N_R2"))
                    .andExpect(jsonPath("$.operationalAuthority").value(false))
                    .andExpect(jsonPath("$.arms.length()").value(13))
                    .andExpect(jsonPath("$.responseLinkStatus").value("NONE_RESEARCH_ONLY"));
        } finally {
            SecurityContextHolder.clearContext();
        }
    }
}
