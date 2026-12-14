package io.sentinelx.nexushr.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.sentinelx.nexushr.auth.telemetry.ClientAddressProperties;
import io.sentinelx.nexushr.auth.telemetry.ClientAddressResolver;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextFactory;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextHolder;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class RequestCorrelationFilterTests {
    private RequestCorrelationFilter filter;

    @BeforeEach
    void setUp() {
        ClientAddressResolver resolver =
                new ClientAddressResolver(new ClientAddressProperties("10.20.0.10/32"));
        RequestTelemetryContextFactory factory = mock(RequestTelemetryContextFactory.class);
        when(factory.create(anyString(), any(RequestIdOrigin.class),
                org.mockito.ArgumentMatchers.<Optional<String>>any()))
                .thenAnswer(invocation -> new RequestTelemetryContext(
                        invocation.getArgument(0), invocation.getArgument(1),
                        Instant.parse("2026-10-01T00:00:00Z"), "nexus-hr"));
        filter = new RequestCorrelationFilter(resolver, factory, new java.security.SecureRandom());
    }

    @Test
    void callerResearchRunHeaderCannotEnrollARequestInProducerEvidence() throws Exception {
        var request = request("198.51.100.10", null, null);
        request.addHeader("X-Sentinel-Collection-Run-ID", "11111111-1111-4111-8111-111111111111");
        request.addHeader("sentinel-collection-run-id", "11111111-1111-4111-8111-111111111111");
        var evidence = new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence();
        var normal = java.util.UUID.fromString("99999999-9999-4999-8999-999999999999");
        filter.doFilter(request, new MockHttpServletResponse(), (servletRequest, servletResponse) -> {
            var context = RequestTelemetryContextHolder.current().orElseThrow();
            assertThat(evidence.runFor(context, normal)).isEqualTo(normal);
            assertThat(evidence.requiresWitness(context)).isFalse();
        });
    }

    @Test
    void directClientRequestIdAndOriginSpoofAreIgnored() throws Exception {
        String supplied = "0123456789abcdef0123456789abcdef";
        MockHttpServletRequest request = request("198.51.100.10", supplied, "EDGE_GENERATED");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, (servletRequest, servletResponse) -> {
            RequestTelemetryContext context = RequestTelemetryContextHolder.current().orElseThrow();
            assertThat(context.requestIdOrigin()).isEqualTo(RequestIdOrigin.APPLICATION_GENERATED);
            assertThat(context.requestId()).isNotEqualTo(supplied).matches("^[0-9a-f]{32}$");
        });
        assertThat(response.getHeader("X-Request-ID")).matches("^[0-9a-f]{32}$").isNotEqualTo(supplied);
        assertThat(RequestTelemetryContextHolder.current()).isEmpty();
    }

    @Test
    void trustedProxyMaySupplyOnlyExactEdgeIdentity() throws Exception {
        String edgeId = "abcdef0123456789abcdef0123456789";
        MockHttpServletRequest request = request("10.20.0.10", edgeId, "EDGE_GENERATED");
        filter.doFilter(request, new MockHttpServletResponse(), (servletRequest, servletResponse) -> {
            RequestTelemetryContext context = RequestTelemetryContextHolder.current().orElseThrow();
            assertThat(context.requestId()).isEqualTo(edgeId);
            assertThat(context.requestIdOrigin()).isEqualTo(RequestIdOrigin.EDGE_GENERATED);
        });
    }

    @Test
    void malformedOrInconsistentTrustedHopFallsBackToApplicationIdentity() throws Exception {
        for (String[] headers : new String[][] {
                {"not-canonical", "EDGE_GENERATED"},
                {"abcdef0123456789abcdef0123456789", "APPLICATION_GENERATED"},
                {"abcdef0123456789abcdef0123456789", null}
        }) {
            MockHttpServletRequest request = request("10.20.0.10", headers[0], headers[1]);
            filter.doFilter(request, new MockHttpServletResponse(), (servletRequest, servletResponse) -> {
                RequestTelemetryContext context = RequestTelemetryContextHolder.current().orElseThrow();
                assertThat(context.requestIdOrigin()).isEqualTo(RequestIdOrigin.APPLICATION_GENERATED);
                assertThat(context.requestId()).matches("^[0-9a-f]{32}$").isNotEqualTo(headers[0]);
            });
        }
    }

    @Test
    void generatedIdsDifferAndRemainStableForOneRequest() throws Exception {
        MockHttpServletRequest first = request("198.51.100.10", "tenant-acme-user-alice", null);
        MockHttpServletRequest second = request("198.51.100.10", null, null);
        filter.doFilterInternal(first, new MockHttpServletResponse(), (request, response) -> {});
        String firstId = String.valueOf(first.getAttribute(RequestCorrelationFilter.REQUEST_ID_ATTRIBUTE));
        filter.doFilterInternal(first, new MockHttpServletResponse(), (request, response) ->
                assertThat(request.getAttribute(RequestCorrelationFilter.REQUEST_ID_ATTRIBUTE)).isEqualTo(firstId));
        filter.doFilterInternal(second, new MockHttpServletResponse(), (request, response) -> {});
        String secondId = String.valueOf(second.getAttribute(RequestCorrelationFilter.REQUEST_ID_ATTRIBUTE));
        assertThat(firstId).matches("^[0-9a-f]{32}$").doesNotContain("acme", "alice");
        assertThat(secondId).matches("^[0-9a-f]{32}$").isNotEqualTo(firstId);
    }

    private static MockHttpServletRequest request(String remote, String requestId, String origin) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr(remote);
        if (requestId != null) request.addHeader("X-Request-ID", requestId);
        if (origin != null) request.addHeader(RequestCorrelationFilter.ORIGIN_HEADER, origin);
        return request;
    }
}
