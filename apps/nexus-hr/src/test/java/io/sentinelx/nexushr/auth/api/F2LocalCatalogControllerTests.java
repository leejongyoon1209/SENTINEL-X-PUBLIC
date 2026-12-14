package io.sentinelx.nexushr.auth.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryEmitter;
import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryOperation;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.mock.web.MockHttpServletRequest;

class F2LocalCatalogControllerTests {
    private static final String TENANT = "10000000-0000-4000-8000-000000000001";
    private final ApplicationTelemetryEmitter emitter = mock(ApplicationTelemetryEmitter.class);
    private final ApplicationTelemetryOperation operation = mock(ApplicationTelemetryOperation.class);
    private final F2LocalCatalogController controller = new F2LocalCatalogController(emitter, TENANT, "EMPLOYEE");

    @Test void servesOnlySyntheticReadOnlyCatalogForScopedActor() {
        when(emitter.localCatalogRead()).thenReturn(operation);
        Jwt actor = actor(TENANT, "EMPLOYEE");
        var request = new MockHttpServletRequest("GET", "/api/v1/lab/f2/records");
        request.setParameter("kind", "policy");
        request.setParameter("page", "1");
        assertThat(controller.index(actor, new MockHttpServletRequest())).containsEntry("synthetic", true);
        assertThat(controller.records(actor, "policy", 1, request)).containsEntry("records", java.util.List.of("s1", "s2"));
        assertThat(controller.record(actor, "s1", new MockHttpServletRequest())).containsEntry("category", "policy");
        verify(operation, org.mockito.Mockito.times(3)).completed();
    }

    @Test void rejectsOtherTenantBeforeReturningCatalogData() {
        when(emitter.localCatalogRead()).thenReturn(operation);
        assertThatThrownBy(() -> controller.index(actor("20000000-0000-4000-8000-000000000001", "EMPLOYEE"),
                new MockHttpServletRequest()))
                .isInstanceOf(ResponseStatusException.class);
        verify(operation).policyDenied();
    }

    @Test void rejectsInertOrDuplicateParametersInsteadOfCreatingAClassMarker() {
        when(emitter.localCatalogRead()).thenReturn(operation);
        var request = new MockHttpServletRequest("GET", "/api/v1/lab/f2/records");
        request.setParameter("unused", "marker");
        assertThatThrownBy(() -> controller.records(actor(TENANT, "EMPLOYEE"), "all", 1, request))
                .isInstanceOf(ResponseStatusException.class);
    }

    @Test void missingScopeFailsStartup() {
        assertThatThrownBy(() -> new F2LocalCatalogController(emitter, "", "EMPLOYEE"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new F2LocalCatalogController(emitter, TENANT, ""))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test void catalogBeanRequiresBothExplicitProfileAndProperty() {
        var base = new ApplicationContextRunner()
                .withBean(ApplicationTelemetryEmitter.class, () -> emitter)
                .withUserConfiguration(F2LocalCatalogController.class);
        base.run(context -> assertThat(context).doesNotHaveBean(F2LocalCatalogController.class));
        base.withPropertyValues("sentinel.research.f2.local-catalog.enabled=true",
                        "sentinel.research.f2.local-catalog.tenant-id=" + TENANT,
                        "sentinel.research.f2.local-catalog.role=EMPLOYEE")
                .run(context -> assertThat(context).doesNotHaveBean(F2LocalCatalogController.class));
        base.withPropertyValues("spring.profiles.active=f2-local-lab")
                .run(context -> assertThat(context).doesNotHaveBean(F2LocalCatalogController.class));
        base.withPropertyValues("spring.profiles.active=f2-local-lab",
                        "sentinel.research.f2.local-catalog.enabled=true",
                        "sentinel.research.f2.local-catalog.tenant-id=" + TENANT,
                        "sentinel.research.f2.local-catalog.role=EMPLOYEE")
                .run(context -> assertThat(context).hasSingleBean(F2LocalCatalogController.class));
    }

    private static Jwt actor(String tenant, String role) {
        return Jwt.withTokenValue("synthetic-test-only")
                .header("alg", "none")
                .claim("sub", "30000000-0000-4000-8000-000000000001")
                .claim("tenant_id", tenant).claim("role", role).build();
    }
}
