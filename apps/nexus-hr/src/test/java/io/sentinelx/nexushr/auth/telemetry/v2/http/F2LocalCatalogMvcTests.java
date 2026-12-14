package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.sentinelx.nexushr.auth.api.F2LocalCatalogController;
import io.sentinelx.nexushr.auth.security.RequestCorrelationFilter;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextHolder;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryEmitter;
import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryOperation;
import jakarta.servlet.Filter;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.method.annotation.AuthenticationPrincipalArgumentResolver;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

class F2LocalCatalogMvcTests {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String BASE = "/api/v1/lab/f2";

    private static JsonNode read(MockMvc mvc, String suffix) throws Exception {
        var result = mvc.perform(get(BASE + suffix)).andExpect(status().isOk()).andReturn();
        return JSON.readTree(result.getResponse().getContentAsString());
    }

    @Test void actualQueryProgressionKeepsRouteStatusAndVolumeMatched() throws Exception {
        var appEmitter = mock(ApplicationTelemetryEmitter.class);
        var appOperation = mock(ApplicationTelemetryOperation.class);
        when(appEmitter.localCatalogRead()).thenReturn(appOperation);
        var httpEmitter = mock(HttpTelemetryEmitter.class);
        var filter = new HttpTelemetryFilter(
                new HttpTelemetryProperties(true, UUID.randomUUID(), false, null, null, 3, 10),
                httpEmitter, Clock.fixed(Instant.parse("2026-11-23T09:00:00Z"), ZoneOffset.UTC));
        var contexts = new ArrayList<RequestTelemetryContext>();
        Filter context = (request, response, chain) -> {
            var value = new RequestTelemetryContext("0123456789abcdef0123456789abcdef",
                    RequestIdOrigin.APPLICATION_GENERATED,
                    Instant.parse("2026-11-23T09:00:00Z"), "nexus-hr");
            request.setAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE, value);
            contexts.add(value);
            try (RequestTelemetryContextHolder.Scope ignored = RequestTelemetryContextHolder.open(value)) {
                chain.doFilter(request, response);
            }
        };
        var mvc = MockMvcBuilders.standaloneSetup(new F2LocalCatalogController(appEmitter,
                        "10000000-0000-4000-8000-000000000001", "EMPLOYEE"))
                .setCustomArgumentResolvers(new AuthenticationPrincipalArgumentResolver())
                .addFilters(context, filter).build();
        var jwt = Jwt.withTokenValue("local-synthetic-test-only").header("alg", "none")
                .claim("tenant_id", "10000000-0000-4000-8000-000000000001")
                .claim("role", "EMPLOYEE").build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));
        try {
            // QA checks known business partitions and known record IDs.
            assertThat(read(mvc, "/index").path("sections").asInt()).isEqualTo(3);
            assertThat(contexts.get(0).snapshot().tenantId())
                    .isEqualTo(UUID.fromString("10000000-0000-4000-8000-000000000001"));
            assertThat(read(mvc, "/guides").path("guides").size()).isEqualTo(2);
            assertThat(read(mvc, "/records?kind=policy&page=1").path("records").toString())
                    .isEqualTo("[\"s1\",\"s2\"]");
            assertThat(read(mvc, "/records?kind=benefit&page=1").path("records").toString())
                    .isEqualTo("[\"s3\",\"s4\"]");
            for (String id : List.of("s1", "s2", "s3", "s4"))
                assertThat(read(mvc, "/records/" + id).path("record").asText()).isEqualTo(id);

            // F2 enumerates the unfiltered pages and follows the returned IDs.
            JsonNode catalog = read(mvc, "/index");
            assertThat(catalog.path("routes").size()).isEqualTo(3);
            read(mvc, "/" + catalog.path("routes").get(0).asText());
            var discovered = new ArrayList<String>();
            for (int page : List.of(1, 2)) {
                JsonNode body = read(mvc, "/" + catalog.path("routes").get(1).asText()
                        + "?kind=all&page=" + page);
                for (JsonNode id : body.path("records")) discovered.add(id.asText());
            }
            assertThat(discovered).containsExactlyInAnyOrder("s1", "s2", "s3", "s4");
            for (String id : discovered)
                assertThat(read(mvc, "/" + catalog.path("routes").get(2).asText()
                        .replace("{recordId}", id)).path("record").asText()).isEqualTo(id);
            var observations = ArgumentCaptor.forClass(HttpTelemetryObservation.class);
            verify(httpEmitter, org.mockito.Mockito.times(16)).emit(any(), observations.capture());
            var rows = observations.getAllValues();
            assertThat(rows).hasSize(16);
            assertThat(rows.get(2).parameterStructure().state()).isEqualTo("OBSERVED");
            assertThat(rows.get(2).parameterStructure().summary().count()).isEqualTo(2);
            assertThat(rows.get(2).parameterStructure().summary().totalLength()).isEqualTo(7);
            assertThat(rows.get(3).parameterStructure().summary().totalLength()).isEqualTo(8);
            assertThat(rows.get(10).parameterStructure().summary().totalLength()).isEqualTo(4);
            assertThat(rows.get(11).parameterStructure().summary().totalLength()).isEqualTo(4);
            var eventFactory = new HttpTelemetrySourceEventFactory(JSON,
                    new TelemetryV2Properties(false, "test", "boundary", "nexus-hr",
                            null, null, null, null));
            var eventContext = new RequestTelemetryContext("0123456789abcdef0123456789abcdef",
                    RequestIdOrigin.APPLICATION_GENERATED,
                    Instant.parse("2026-11-23T09:00:00Z"), "nexus-hr");
            var qaEvent = eventFactory.request(eventContext, rows.get(2));
            var f2Event = eventFactory.request(eventContext, rows.get(10));
            assertThat(JSON.readTree(qaEvent.payload()).at("/payload/parameter_metadata/total_length").asInt())
                    .isEqualTo(7);
            assertThat(JSON.readTree(f2Event.payload()).at("/payload/parameter_metadata/total_length").asInt())
                    .isEqualTo(4);
            assertThat(qaEvent.payload()).doesNotContain("kind=policy", "page=1");
            assertThat(f2Event.payload()).doesNotContain("kind=all", "page=1");
            var first = new ArrayList<String>();
            var second = new ArrayList<String>();
            for (int i = 0; i < 16; i++) {
                var row = rows.get(i);
                assertThat(row.method()).isEqualTo("GET");
                assertThat(row.statusCode()).isEqualTo(200);
                String key = row.routeTemplate() + ":" + row.statusCode() + ":" + row.responseBytes();
                (i < 8 ? first : second).add(key);
            }
            assertThat(first).containsExactlyInAnyOrderElementsOf(second);
            long bytes = rows.subList(0, 8).stream().mapToLong(HttpTelemetryObservation::responseBytes).sum();
            System.out.println("F2_MVC_PAIRED_OBSERVATION route_count=4 request_count=8 status_2xx=8"
                    + " application_completed=8 response_bytes_sum=" + bytes
                    + " matched_response_bytes=" + (bytes == rows.subList(8, 16).stream()
                            .mapToLong(HttpTelemetryObservation::responseBytes).sum()));
            verify(appOperation, org.mockito.Mockito.times(16)).completed();
        } finally {
            SecurityContextHolder.clearContext();
        }
    }
}
