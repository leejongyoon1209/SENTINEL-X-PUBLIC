package io.sentinelx.nexushr.auth.telemetry;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class ClientAddressResolverTests {
    private final ClientAddressResolver resolver =
            new ClientAddressResolver(new ClientAddressProperties("10.20.0.10/32,2001:db8:10::/64"));

    @Test
    void trustedProxyUsesOneValidCanonicalForwardedAddress() {
        assertThat(resolve("10.20.0.10", "192.0.2.44", null)).isEqualTo("192.0.2.44");
        assertThat(resolve("2001:db8:10::5", "2001:0DB8:0:0:0:0:0:44", null)).isEqualTo("2001:db8::44");
    }

    @Test
    void spoofedChainMalformedAndEmptyForwardingFallBackToTrustedPeer() {
        assertThat(resolve("10.20.0.10", "198.51.100.8, 192.0.2.44", null)).isEqualTo("10.20.0.10");
        assertThat(resolve("10.20.0.10", "not-an-address", null)).isEqualTo("10.20.0.10");
        assertThat(resolve("10.20.0.10", "", null)).isEqualTo("10.20.0.10");
    }

    @Test
    void untrustedPeerCannotOverrideItsAddress() {
        assertThat(resolve("198.51.100.20", "192.0.2.99", "192.0.2.98")).isEqualTo("198.51.100.20");
    }

    @Test
    void trustedProxyMayUseRealIpWhenForwardedForIsMissing() {
        assertThat(resolve("10.20.0.10", null, "192.0.2.77")).isEqualTo("192.0.2.77");
    }

    @Test
    void ipv4AndIpv6PeersAreNormalizedAndInvalidPeerHasSafeFallback() {
        assertThat(resolve("192.0.2.7", null, null)).isEqualTo("192.0.2.7");
        assertThat(resolve("2001:0db8:0:0:0:0:0:7", null, null)).isEqualTo("2001:db8::7");
        assertThat(resolve("invalid-peer", "192.0.2.8", null)).isEqualTo("0.0.0.0");
    }

    @Test
    void trustedPeerAndInvalidOptionalResolutionAreExplicit() {
        var trusted = new MockHttpServletRequest();
        trusted.setRemoteAddr("10.20.0.10");
        assertThat(resolver.isTrustedPeer(trusted)).isTrue();
        var invalid = new MockHttpServletRequest();
        invalid.setRemoteAddr("invalid-peer");
        assertThat(resolver.isTrustedPeer(invalid)).isFalse();
        assertThat(resolver.resolveCanonical(invalid)).isEmpty();
    }

    private String resolve(String remoteAddress, String forwardedFor, String realIp) {
        var request = new MockHttpServletRequest();
        request.setRemoteAddr(remoteAddress);
        if (forwardedFor != null) request.addHeader("X-Forwarded-For", forwardedFor);
        if (realIp != null) request.addHeader("X-Real-IP", realIp);
        return resolver.resolve(request);
    }
}
