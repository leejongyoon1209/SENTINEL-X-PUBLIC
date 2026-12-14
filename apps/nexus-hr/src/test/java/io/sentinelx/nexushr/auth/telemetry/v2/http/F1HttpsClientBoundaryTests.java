package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import io.sentinelx.nexushr.auth.security.*;
import jakarta.servlet.*;
import java.nio.file.Path;
import java.security.PublicKey;
import java.security.cert.*;
import java.util.*;
import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletContextInitializerBeans;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.Ordered;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.*;

/** Synthetic certificate OBJECTS only: no issuer/key/certificate issuance or sockets. */
class F1HttpsClientBoundaryTests {
    @TempDir Path temp;
    X509Certificate issuer,leaf;
    @BeforeEach void certificates() throws Exception {
        issuer=mock(X509Certificate.class);leaf=mock(X509Certificate.class);
        when(issuer.getSubjectX500Principal()).thenReturn(F1HttpsClientBoundary.ISSUER);
        when(issuer.getIssuerX500Principal()).thenReturn(F1HttpsClientBoundary.ISSUER);
        when(issuer.getBasicConstraints()).thenReturn(0);
        when(issuer.getKeyUsage()).thenReturn(new boolean[]{false,false,false,false,false,true});
        when(issuer.getEncoded()).thenReturn("SYNTHETIC_ISSUER".getBytes());
        when(issuer.getPublicKey()).thenReturn(mock(PublicKey.class));
        when(leaf.getSubjectX500Principal()).thenReturn(F1HttpsClientBoundary.CLIENT);
        when(leaf.getIssuerX500Principal()).thenReturn(F1HttpsClientBoundary.ISSUER);
        when(leaf.getBasicConstraints()).thenReturn(-1); when(leaf.getKeyUsage()).thenReturn(new boolean[]{true});
        when(leaf.getExtendedKeyUsage()).thenReturn(List.of(F1HttpsClientBoundary.CLIENT_AUTH));
        when(leaf.getEncoded()).thenReturn("SYNTHETIC_APPROVED_LEAF".getBytes());
    }
    F1HttpsClientBoundary boundary(Set<String> rules,Runnable check) throws Exception {
        return new F1HttpsClientBoundary(issuer,F1HttpsClientBoundary.hash(leaf.getEncoded()),rules,
                D1ServletSecurityTests.CLOCK,check);
    }
    FilterRegistrationBean<Filter> registration(Set<String> rules) throws Exception {
        var r=new FilterRegistrationBean<Filter>(boundary(rules,()->{}));
        r.setName("syntheticHttpsBoundary"); r.setOrder(Ordered.HIGHEST_PRECEDENCE);
        r.setMatchAfter(false);r.setDispatcherTypes(EnumSet.allOf(jakarta.servlet.DispatcherType.class));return r;
    }
    MockHttpServletRequest request() {
        var r=new MockHttpServletRequest("POST",D1ServletSecurityTests.LOGIN);
        r.setSecure(true);r.setScheme("https");r.setAttribute("jakarta.servlet.request.cipher_suite","TLS_AES_128_GCM_SHA256");
        r.setAttribute("jakarta.servlet.request.X509Certificate",new X509Certificate[]{leaf});return r;
    }
    @ParameterizedTest @ValueSource(strings={"missing","sameIssuer","issuer","eku","caLeaf","signature","expired",
            "header","plain","cipher","query","path","method","dispatch","chain","authType","revalidation"})
    void rejectsBeforeAnyDownstreamSideEffect(String change) throws Exception {
        var filter=boundary(Set.of("POST "+D1ServletSecurityTests.LOGIN),()->{
            if(change.equals("revalidation"))throw new IllegalArgumentException("SYNTHETIC_CHANGED");
        });
        var request=request();
        switch(change) {
            case "missing" -> request.removeAttribute("jakarta.servlet.request.X509Certificate");
            case "header" -> {request.removeAttribute("jakarta.servlet.request.X509Certificate");request.addHeader("X-Forwarded-Client-Cert","FORGED");}
            case "sameIssuer" -> when(leaf.getEncoded()).thenReturn("UNAPPROVED_SAME_ISSUER".getBytes());
            case "issuer" -> when(leaf.getIssuerX500Principal()).thenReturn(new X500Principal("CN=Other CA"));
            case "eku" -> when(leaf.getExtendedKeyUsage()).thenReturn(List.of("1.3.6.1.5.5.7.3.1"));
            case "caLeaf" -> when(leaf.getBasicConstraints()).thenReturn(0);
            case "signature" -> doThrow(new CertificateException("SYNTHETIC_BAD_SIGNATURE")).when(leaf).verify(any(PublicKey.class));
            case "expired" -> doThrow(new CertificateExpiredException()).when(leaf).checkValidity(any(Date.class));
            case "plain" -> {request.setSecure(false);request.setScheme("http");}
            case "cipher" -> request.removeAttribute("jakarta.servlet.request.cipher_suite");
            case "query" -> request.setQueryString("x=1");
            case "path" -> request.setRequestURI("/actuator/health");
            case "method" -> request.setMethod("GET");
            case "dispatch" -> request.setDispatcherType(jakarta.servlet.DispatcherType.ERROR);
            case "chain" -> request.setAttribute("jakarta.servlet.request.X509Certificate",new X509Certificate[]{leaf,leaf});
            case "authType" -> request.setAuthType("BASIC");
            default -> { }
        }
        var response=new MockHttpServletResponse();var downstream=mock(FilterChain.class);
        filter.doFilter(request,response,downstream);
        verifyNoInteractions(downstream);assertThat(response.getStatus()).isEqualTo(403);
        assertThat(response.getContentAsByteArray()).isEmpty();assertThat(response.getHeader("X-Request-ID")).isNull();
    }
    @Test void validIdentityContinuesWithoutReplacingJwtOrD1() throws Exception {
        var f=boundary(Set.of("POST "+D1ServletSecurityTests.LOGIN),()->{});
        var chain=mock(FilterChain.class);var r=request();var response=new MockHttpServletResponse();
        f.doFilter(r,response,chain);verify(chain).doFilter(r,response);verify(leaf).verify(issuer.getPublicKey());
    }
    @Test void handshakeOnlyPolicyDeniesEveryHttpRequest() throws Exception {
        var response=new MockHttpServletResponse();var chain=mock(FilterChain.class);
        boundary(Set.of(),()->{}).doFilter(request(),response,chain);
        verifyNoInteractions(chain);assertThat(response.getStatus()).isEqualTo(403);
    }
    @Test void bootRegistrationOrderAndRealTelemetryChainRejectBeforeD1Persistence() throws Exception {
        var original=new D1ServletSecurityTests();original.temp=temp;
        try(var h=original.new Harness(true,D1ServletSecurityTests.TENANT,D1ServletSecurityTests.NOW.plusSeconds(20),false,500,
                registration(Set.of("POST "+D1ServletSecurityTests.LOGIN)))) {
            var result=h.mvc.perform(post(D1ServletSecurityTests.LOGIN).secure(true)
                    .header("X-Sentinel-Correlation",D1ServletSecurityTests.TOKEN)
                    .contentType("application/json").content(D1ServletSecurityTests.BODY))
                    .andExpect(status().isForbidden()).andReturn();
            assertThat(result.getRequest().getAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE)).isNull();
            assertThat(result.getResponse().getHeader("X-Request-ID")).isNull();
            verifyNoInteractions(h.httpBox,h.authBox,h.users);
            assertThat(h.payloads).isEmpty();assertThat(h.journal("b1")).isEmpty();assertThat(h.journal("b3")).isEmpty();
            // Boot's actual registrations through Tomcat's real Dynamic mapping implementation,
            // WITHOUT a Tomcat lifecycle, connector, port or request to a running server.
            var mappings=new MappingContext();
            var initializers=new ServletContextInitializerBeans(h.web.getBeanFactory());
            for(var initializer:initializers)initializer.onStartup(mappings);
            var filters=Arrays.stream(mappings.tomcat.findFilterMaps())
                    .map(map->mappings.filters.get(map.getFilterName())).toList();
            assertThat(filters.get(0)).isInstanceOf(F1HttpsClientBoundary.class);
            int correlation=-1,telemetry=-1;
            for(int i=0;i<filters.size();i++) {
                if(filters.get(i) instanceof RequestCorrelationFilter)correlation=i;
                if(filters.get(i) instanceof HttpTelemetryFilter)telemetry=i;
            }
            assertThat(correlation).isGreaterThan(0);assertThat(telemetry).isGreaterThan(correlation);
        }
    }
    @Test void certificateDoesNotBypassJwtOrD1() throws Exception {
        var original=new D1ServletSecurityTests();original.temp=temp;
        try(var h=original.new Harness(false,D1ServletSecurityTests.TENANT,D1ServletSecurityTests.NOW.plusSeconds(20),false,500,
                registration(Set.of("GET /private")))) {
            h.mvc.perform(get("/private").secure(true).with(r->{r.setScheme("https");
                r.setAttribute("jakarta.servlet.request.X509Certificate",new X509Certificate[]{leaf});
                r.setAttribute("jakarta.servlet.request.cipher_suite","TLS_AES_128_GCM_SHA256");return r;}))
                .andExpect(status().isUnauthorized());
        }
    }
    @Test void invalidConfigurationAndReservedOrderFailClosed() throws Exception {
        assertThatThrownBy(()->boundary(Set.of("GET /bad?query"),()->{})).isInstanceOf(IllegalArgumentException.class);
        var registration=registration(Set.of());registration.setOrder(Ordered.HIGHEST_PRECEDENCE+2);
        assertThatThrownBy(()->F1HttpsClientConfiguration.verifyOrdering(List.of(registration)))
                .isInstanceOf(IllegalArgumentException.class);
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        var correlation=new FilterRegistrationBean<Filter>(mock(RequestCorrelationFilter.class));
        correlation.setOrder(Ordered.HIGHEST_PRECEDENCE+1);
        var telemetry=new FilterRegistrationBean<Filter>(mock(HttpTelemetryFilter.class));
        telemetry.setOrder(Ordered.HIGHEST_PRECEDENCE+10);
        var proxy=new org.springframework.boot.web.servlet.DelegatingFilterProxyRegistrationBean("springSecurityFilterChain");
        proxy.setOrder(Ordered.HIGHEST_PRECEDENCE);
        assertThatThrownBy(()->F1HttpsClientConfiguration.verifyOrdering(List.of(registration,correlation,telemetry,proxy)))
                .isInstanceOf(IllegalArgumentException.class);
    }
    @ParameterizedTest @ValueSource(strings={"TRUE","typo","true"})
    void malformedOrIncompleteEnablementFailsStartup(String enabled) {
        try(var context=new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("synthetic",Map.of("sentinel.f1.https.enabled",enabled)));
            context.register(F1HttpsClientConfiguration.class);
            assertThatThrownBy(context::refresh).isInstanceOf(RuntimeException.class);
        }
    }
    @Test void defaultDisabledDoesNotLoadPolicyOrChangeNonF1Runtime() {
        try(var context=new AnnotationConfigApplicationContext(F1HttpsClientConfiguration.class)) {
            assertThat(context.getBean("f1HttpsClientRegistration",FilterRegistrationBean.class).isEnabled()).isFalse();
        }
    }
    @Test void exclusiveHttpsTrustStoreRejectsAdditionalCaAndPrivateEntries() throws Exception {
        var store=mock(java.security.KeyStore.class);
        when(store.size()).thenReturn(1);when(store.aliases()).thenAnswer(call->Collections.enumeration(List.of("https-only")));
        when(store.isCertificateEntry("https-only")).thenReturn(true);when(store.getCertificate("https-only")).thenReturn(issuer);
        F1HttpsClientConfiguration.verifyTrustStore(store,issuer);
        when(store.size()).thenReturn(2);
        assertThatThrownBy(()->F1HttpsClientConfiguration.verifyTrustStore(store,issuer)).isInstanceOf(IllegalArgumentException.class);
        when(store.size()).thenReturn(1);when(store.isCertificateEntry("https-only")).thenReturn(false);
        assertThatThrownBy(()->F1HttpsClientConfiguration.verifyTrustStore(store,issuer)).isInstanceOf(IllegalArgumentException.class);
    }
    @Test void approvedCertificateDoesNotEnrollRejectedD1Token() throws Exception {
        var original=new D1ServletSecurityTests();original.temp=temp;
        try(var h=original.new Harness(true,D1ServletSecurityTests.TENANT,D1ServletSecurityTests.NOW.plusSeconds(20),false,500,
                registration(Set.of("POST "+D1ServletSecurityTests.LOGIN)))) {
            var result=h.mvc.perform(post(D1ServletSecurityTests.LOGIN).secure(true)
                    .header("X-Sentinel-Correlation","f".repeat(32))
                    .contentType("application/json").content(D1ServletSecurityTests.BODY).with(r->{
                        r.setScheme("https");r.setAttribute("jakarta.servlet.request.X509Certificate",new X509Certificate[]{leaf});
                        r.setAttribute("jakarta.servlet.request.cipher_suite","TLS_AES_128_GCM_SHA256");return r;}))
                    .andExpect(status().isUnauthorized()).andReturn();
            assertThat(D1ServletSecurityTests.context(result).snapshot().unavailable()).containsKey("d1_admission");
            assertThat(h.journal("b3")).doesNotContain("\"phase\":\"INGRESS\"");
        }
    }
    static final class MappingContext extends MockServletContext {
        final org.apache.catalina.core.StandardContext tomcat=new org.apache.catalina.core.StandardContext();
        final Map<String,Filter> filters=new HashMap<>();
        @Override public FilterRegistration.Dynamic addFilter(String name,Filter filter) {
            filters.put(name,filter);
            var definition=new org.apache.tomcat.util.descriptor.web.FilterDef();
            definition.setFilterName(name);definition.setFilterClass(filter.getClass().getName());definition.setFilter(filter);
            tomcat.addFilterDef(definition);
            return new org.apache.catalina.core.ApplicationFilterRegistration(definition,tomcat);
        }
    }
}
