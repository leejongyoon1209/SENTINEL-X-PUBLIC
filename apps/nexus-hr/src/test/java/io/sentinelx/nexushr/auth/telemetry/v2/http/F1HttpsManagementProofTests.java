package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import io.sentinelx.nexushr.auth.security.*;
import jakarta.servlet.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.web.servlet.*;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.*;

/** Synthetic certificates/servlet dispatch only. No network, issuance or persistent replay. */
class F1HttpsManagementProofTests {
    @TempDir Path temp;
    F1HttpsClientBoundaryTests b;
    AtomicLong nanos;
    F1HttpsManagementProof proof;
    F1HttpsClientBoundary boundary;
    static final Instant NOW=Instant.parse("2026-10-29T00:00:00Z");
    static final String ATTEMPT="11111111-1111-4111-8111-111111111111";
    @BeforeEach void setup() throws Exception {
        b=new F1HttpsClientBoundaryTests();b.temp=temp;b.certificates();nanos=new AtomicLong();
        proof=new F1HttpsManagementProof("a".repeat(64),"d".repeat(64),NOW,NOW.plusSeconds(10),Clock.fixed(NOW,ZoneOffset.UTC),nanos::get);
        boundary=new F1HttpsClientBoundary(b.issuer,F1HttpsClientBoundary.hash(b.leaf.getEncoded()),Set.of(),
                Clock.fixed(NOW,ZoneOffset.UTC),()->{},proof);
    }
    static byte[] body(String attempt,String challenge) {
        return ("{\"version\":\""+F1HttpsManagementProof.VERSION+"\",\"attempt_id\":\""+attempt+"\",\"challenge\":\""+challenge+"\"}").getBytes(StandardCharsets.US_ASCII);
    }
    MockHttpServletRequest request() {
        var r=b.request();r.setRequestURI(F1HttpsManagementProof.PATH);
        r.setAttribute(org.apache.tomcat.util.net.SSLSupport.PROTOCOL_VERSION_KEY,"TLSv1.3");
        r.addHeader("Host","nexus-hr:8081");r.addHeader("Connection","close");r.setContentType("application/json");
        r.setContent(body(ATTEMPT,"1".repeat(64)));r.addHeader("Content-Length",r.getContentAsByteArray().length);return r;
    }
    MockHttpServletResponse execute(MockHttpServletRequest r) throws Exception {
        var out=new MockHttpServletResponse();var chain=mock(FilterChain.class);
        boundary.doFilter(r,out,chain);verifyNoInteractions(chain);
        assertThat(r.getAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE)).isNull();
        assertThat(out.getHeader("X-Request-ID")).isNull();assertThat(r.getSession(false)).isNull();return out;
    }
    @Test void positiveIsTerminalAndDerivedFromActualPeer() throws Exception {
        var r=request();assertThat(r.getContentAsByteArray().length).isLessThanOrEqualTo(256);
        var out=execute(r);assertThat(out.getStatus()).isEqualTo(200);
        assertThat(out.getContentAsByteArray().length).isLessThanOrEqualTo(2048);
        assertThat(out.getContentAsString()).contains(F1HttpsClientBoundary.hash(b.leaf.getEncoded()),proof.bootIdentity(),"SERVER_CLIENT_IDENTITY_ACCEPTED");
        assertThat(out.getHeader("Connection")).isEqualTo("close");assertThat(out.getHeader("Cache-Control")).isEqualTo("no-store");
    }
    @ParameterizedTest @ValueSource(strings={"missing","sameIssuer","issuer","eku","header","method","path","disabled","oversized","malformed","duplicate","query","tls","chunked","cookie","length","timeout"})
    void negativeNeverExecutesChain(String change) throws Exception {
        var r=request();
        switch(change) {
            case "missing" -> r.removeAttribute("jakarta.servlet.request.X509Certificate");
            case "sameIssuer" -> when(b.leaf.getEncoded()).thenReturn("WRONG_LEAF".getBytes());
            case "issuer" -> when(b.leaf.getIssuerX500Principal()).thenReturn(new javax.security.auth.x500.X500Principal("CN=wrong"));
            case "eku" -> when(b.leaf.getExtendedKeyUsage()).thenReturn(List.of("1.3.6.1.5.5.7.3.1"));
            case "header" -> r.addHeader("X-Forwarded-Client-Cert","FORGED");
            case "method" -> r.setMethod("GET");
            case "path" -> r.setRequestURI("/_f1/https-acceptance/extra");
            case "disabled" -> boundary=new F1HttpsClientBoundary(b.issuer,F1HttpsClientBoundary.hash(b.leaf.getEncoded()),Set.of(),Clock.fixed(NOW,ZoneOffset.UTC),()->{});
            case "oversized" -> {r.setContent(new byte[257]);r.removeHeader("Content-Length");r.addHeader("Content-Length","257");}
            case "malformed" -> r.setContent("{}".getBytes());
            case "duplicate" -> r.addHeader("Host","nexus-hr:8081");
            case "query" -> r.setQueryString("x=1");
            case "tls" -> r.removeAttribute(org.apache.tomcat.util.net.SSLSupport.PROTOCOL_VERSION_KEY);
            case "chunked" -> r.addHeader("Transfer-Encoding","chunked");
            case "cookie" -> r.addHeader("Cookie","SENSITIVE");
            case "length" -> r.setContent(new byte[0]);
            case "timeout" -> nanos.set(10_000_000_000L);
        }
        assertThat(execute(r).getStatus()).isEqualTo(403);
    }
    @Test void replayAndCapacityAreFailClosedWithoutEviction() throws Exception {
        assertThat(execute(request()).getStatus()).isEqualTo(200);
        assertThat(execute(request()).getStatus()).isEqualTo(403);
        for(int i=1;i<256;i++) {
            var r=request();r.setContent(body(UUID.randomUUID().toString(),String.format("%064x",i+1)));
            r.removeHeader("Content-Length");r.addHeader("Content-Length",r.getContentAsByteArray().length);
            assertThat(execute(r).getStatus()).isEqualTo(200);
        }
        var r=request();r.setContent(body(UUID.randomUUID().toString(),"f".repeat(64)));
        r.removeHeader("Content-Length");r.addHeader("Content-Length",r.getContentAsByteArray().length);
        assertThat(execute(r).getStatus()).isEqualTo(403);
    }
    @Test void replayBindsBothAttemptAndChallengeAndConcurrentUse() throws Exception {
        assertThat(execute(request()).getStatus()).isEqualTo(200);
        var reusedAttempt=request();reusedAttempt.setContent(body(ATTEMPT,"2".repeat(64)));
        assertThat(execute(reusedAttempt).getStatus()).isEqualTo(403);
        var reusedChallenge=request();reusedChallenge.setContent(body(UUID.randomUUID().toString(),"1".repeat(64)));
        assertThat(execute(reusedChallenge).getStatus()).isEqualTo(403);
        try(var executor=java.util.concurrent.Executors.newFixedThreadPool(2)) {
            String attempt=UUID.randomUUID().toString();
            java.util.concurrent.Callable<Integer> work=()->{var r=request();r.setContent(body(attempt,"b".repeat(64)));return execute(r).getStatus();};
            var results=executor.invokeAll(List.of(work,work));
            assertThat(List.of(results.get(0).get(),results.get(1).get())).containsExactlyInAnyOrder(200,403);
        }
    }
    @Test void independentWallAndMonotonicExpiryRemainFailClosed() throws Exception {
        var expired=new F1HttpsManagementProof("a".repeat(64),"d".repeat(64),NOW,NOW.plusSeconds(10),
                Clock.fixed(NOW.plusSeconds(10),ZoneOffset.UTC),nanos::get);
        boundary=new F1HttpsClientBoundary(b.issuer,F1HttpsClientBoundary.hash(b.leaf.getEncoded()),Set.of(),Clock.fixed(NOW,ZoneOffset.UTC),()->{},expired);
        assertThat(execute(request()).getStatus()).isEqualTo(403);
        nanos.set(-1);assertThat(execute(request()).getStatus()).isEqualTo(403);
    }
    @Test void bootIdentityAndPolicyAreServerOwned() {
        var other=new F1HttpsManagementProof("a".repeat(64),"d".repeat(64),NOW,NOW.plusSeconds(10),Clock.fixed(NOW,ZoneOffset.UTC),nanos::get);
        assertThat(other.bootIdentity()).isNotEqualTo(proof.bootIdentity());
        assertThat(F1HttpsManagementProof.policyDigest("issuer","leaf",Set.of("GET /b","POST /a"),"deployment",NOW,NOW.plusSeconds(10)))
            .isEqualTo(F1HttpsManagementProof.policyDigest("issuer","leaf",Set.of("POST /a","GET /b"),"deployment",NOW,NOW.plusSeconds(10)));
        assertThatThrownBy(()->new F1HttpsManagementProof("a".repeat(64),"d".repeat(64),NOW,NOW.plusSeconds(11),Clock.systemUTC(),System::nanoTime)).isInstanceOf(IllegalArgumentException.class);
    }
    @ParameterizedTest @ValueSource(strings={"true","TRUE","typo"})
    void enabledProofWithoutBoundaryOrPolicyRejectsStartup(String flag) {
        try(var context=new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("synthetic",Map.of("sentinel.f1.https.proof.enabled",flag)));
            context.register(F1HttpsClientConfiguration.class);
            assertThatThrownBy(context::refresh).isInstanceOf(RuntimeException.class);
        }
    }
    @Test void actualBootMappingsAndD1HarnessObserveZeroProofWrites() throws Exception {
        var registration=new FilterRegistrationBean<Filter>(boundary);registration.setOrder(Integer.MIN_VALUE);registration.setName("f1HttpsClientBoundary");
        registration.setDispatcherTypes(EnumSet.allOf(jakarta.servlet.DispatcherType.class));registration.setMatchAfter(false);
        var original=new D1ServletSecurityTests();original.temp=temp;
        try(var h=original.new Harness(true,D1ServletSecurityTests.TENANT,D1ServletSecurityTests.NOW.plusSeconds(20),false,500,registration)) {
            h.mvc.perform(post(F1HttpsManagementProof.PATH).secure(true).contentType("application/json")
                .header("Host","nexus-hr:8081").header("Connection","close")
                .header("Content-Length",body(ATTEMPT,"a".repeat(64)).length).content(body(ATTEMPT,"a".repeat(64)))
                .with(r->{r.setScheme("https");r.setAttribute("jakarta.servlet.request.X509Certificate",new java.security.cert.X509Certificate[]{b.leaf});
                    r.setAttribute("jakarta.servlet.request.cipher_suite","TLS_AES_128_GCM_SHA256");
                    r.setAttribute(org.apache.tomcat.util.net.SSLSupport.PROTOCOL_VERSION_KEY,"TLSv1.3");return r;}))
                .andExpect(status().isOk()).andExpect(header().doesNotExist("X-Request-ID"));
            verifyNoInteractions(h.httpBox,h.authBox,h.users);assertThat(h.payloads).isEmpty();
            assertThat(h.journal("b1")).isEmpty();assertThat(h.journal("b3")).isEmpty();
            var mappings=new F1HttpsClientBoundaryTests.MappingContext();
            var initializers=new ServletContextInitializerBeans(h.web.getBeanFactory());
            for(var initializer:initializers)initializer.onStartup(mappings);
            var filters=Arrays.stream(mappings.tomcat.findFilterMaps()).map(m->mappings.filters.get(m.getFilterName())).toList();
            assertThat(filters.getFirst()).isSameAs(boundary);
        }
    }
}
