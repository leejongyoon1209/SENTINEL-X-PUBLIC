package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class F2QueryStructureTests {
    @Test void catalogQueryProducesOnlyBoundedNumericShape() {
        var request = new MockHttpServletRequest("GET", "/api/v1/lab/f2/records");
        request.setQueryString("kind=policy&page=2");
        var result = F2QueryStructure.inspect(request, "/api/v1/lab/f2/records");
        assertThat(result.state()).isEqualTo("OBSERVED");
        assertThat(result.summary().count()).isEqualTo(2);
        assertThat(result.summary().nonEmptyCount()).isEqualTo(2);
        assertThat(result.summary().totalLength()).isEqualTo(7);
        assertThat(result.toString()).doesNotContain("policy", "kind", "page");
    }

    @Test void otherRoutesAndUnresolvedPathsNeverParseRawQuery() {
        var request = new MockHttpServletRequest("GET", "/private/path");
        request.setQueryString("password=secret");
        assertThat(F2QueryStructure.inspect(request, "/_unavailable")).isNull();
    }

    @Test void malformedOrOversizedQueriesFailClosed() {
        var request = new MockHttpServletRequest("GET", "/api/v1/lab/f2/records");
        request.setQueryString("kind=%GG");
        assertThat(F2QueryStructure.inspect(request, "/api/v1/lab/f2/records").state())
                .isEqualTo("FAILED_COLLECTION");
        request.setQueryString("kind=" + "a".repeat(4097));
        assertThat(F2QueryStructure.inspect(request, "/api/v1/lab/f2/records").state())
                .isEqualTo("FAILED_COLLECTION");
    }
}
