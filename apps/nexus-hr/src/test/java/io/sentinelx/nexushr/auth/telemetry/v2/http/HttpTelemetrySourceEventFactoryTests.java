package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static org.assertj.core.api.Assertions.assertThat;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class HttpTelemetrySourceEventFactoryTests {
    private final ObjectMapper mapper=new ObjectMapper();
    private final TelemetryV2Properties properties=new TelemetryV2Properties(false,"test","boundary","nexus-hr",null,null,null,null);
    private final HttpTelemetrySourceEventFactory factory=new HttpTelemetrySourceEventFactory(mapper,properties);
    private final RequestTelemetryContext context=new RequestTelemetryContext(
            "0123456789abcdef0123456789abcdef",RequestIdOrigin.APPLICATION_GENERATED,
            Instant.parse("2026-10-04T00:00:00Z"),"nexus-hr");

    @Test void createsDistinctPrivacySafeRequestAndResponseEvents() throws Exception {
        var observation=new HttpTelemetryObservation("POST","/api/v1/auth/login",17,true,401,25,true,1234,"COMPLETED",null,Instant.parse("2026-10-04T00:00:01Z"));
        var request=factory.request(context,observation);var response=factory.response(context,observation);
        assertThat(request.eventId()).isNotEqualTo(response.eventId());
        assertThat(request.topic()).isEqualTo(HttpTelemetryProperties.REQUEST_TOPIC);
        assertThat(response.topic()).isEqualTo(HttpTelemetryProperties.RESPONSE_TOPIC);
        var requestJson=mapper.readTree(request.payload());var responseJson=mapper.readTree(response.payload());
        assertThat(requestJson.at("/payload/request_bytes").asInt()).isEqualTo(17);
        assertThat(requestJson.at("/payload/measurement_basis").asText()).isEqualTo("APP_CONSUMED_BYTES");
        assertThat(responseJson.at("/payload/response_bytes").asInt()).isEqualTo(25);
        assertThat(responseJson.at("/payload/measurement_basis").asText()).isEqualTo("APP_WRITTEN_BYTES");
        assertThat(request.payload()).doesNotContain("query","body","Authorization","Cookie");
        assertThat(response.payload()).doesNotContain("exception","stack","response_body");
    }

    @Test void writesNumericF2QueryShapeWithoutNamesOrValues() throws Exception {
        var servlet = new org.springframework.mock.web.MockHttpServletRequest("GET", "/api/v1/lab/f2/records");
        servlet.setQueryString("kind=policy&page=2");
        var structure = F2QueryStructure.inspect(servlet, "/api/v1/lab/f2/records");
        var observation = new HttpTelemetryObservation("GET", "/api/v1/lab/f2/records", 0, true,
                200, 20, true, 1000, "COMPLETED", null,
                Instant.parse("2026-10-04T00:00:01Z"), structure);
        var created = factory.request(context, observation);
        var payload = mapper.readTree(created.payload()).at("/payload");
        assertThat(payload.path("parameter_parse_state").asText()).isEqualTo("OBSERVED");
        assertThat(payload.at("/parameter_metadata/count").asInt()).isEqualTo(2);
        assertThat(created.payload()).doesNotContain("policy", "kind", "page");
    }
}
