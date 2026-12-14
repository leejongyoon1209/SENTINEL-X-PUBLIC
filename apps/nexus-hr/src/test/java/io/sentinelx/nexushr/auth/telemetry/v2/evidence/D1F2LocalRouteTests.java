package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

final class D1F2LocalRouteTests {
    @Test
    void onlyPinnedF2SyntheticRoutesAndIndicesAreAllowed() {
        assertTrue(D1Admission.f2RouteAllowed(0,"POST","/api/v1/auth/login",null));
        assertTrue(D1Admission.f2RouteAllowed(1,"GET","/api/v1/lab/f2/index",null));
        assertTrue(D1Admission.f2RouteAllowed(2,"GET","/api/v1/lab/f2/guides",null));
        assertTrue(D1Admission.f2RouteAllowed(3,"GET","/api/v1/lab/f2/records","kind=all&page=1"));
        assertTrue(D1Admission.f2RouteAllowed(4,"GET","/api/v1/lab/f2/records","kind=policy&page=1"));
        assertTrue(D1Admission.f2RouteAllowed(5,"GET","/api/v1/lab/f2/records/s4",null));
        assertTrue(D1Admission.f2RouteAllowed(9,"POST","/api/v1/auth/logout",null));
        assertFalse(D1Admission.f2RouteAllowed(0,"GET","/api/v1/lab/f2/index",null));
        assertFalse(D1Admission.f2RouteAllowed(1,"GET","/api/v1/auth/me",null));
        assertFalse(D1Admission.f2RouteAllowed(1,"POST","/api/v1/lab/f2/index",null));
        assertFalse(D1Admission.f2RouteAllowed(2,"GET","/api/v1/lab/f2/records","kind=other&page=1"));
        assertFalse(D1Admission.f2RouteAllowed(2,"GET","/api/v1/lab/f2/records/s5",null));
        assertFalse(D1Admission.f2RouteAllowed(8,"GET","/api/v1/lab/f2/index","debug=true"));
        assertFalse(D1Admission.f2RouteAllowed(9,"GET","/api/v1/lab/f2/records/s1",null));
        assertFalse(D1Admission.f2RouteAllowed(10,"POST","/api/v1/auth/logout",null));
    }
}
