package io.sentinelx.nexushr.response;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class ResponseCommandParserTests {
    private final ResponseCommandParser parser=new ResponseCommandParser(JsonMapper.builder().build());
    @Test void validatesAndCanonicalizesSourceIp(){
        assertThat(parser.parse(command("2001:0db8:0:0:0:0:0:1")).targetValue()).isEqualTo("2001:db8::1");
    }
    @Test void rejectsHostnameCidrAndWrongScope(){
        assertThatThrownBy(()->parser.parse(command("attacker.example"))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(()->parser.parse(command("192.0.2.0/24"))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(()->parser.parse(command("192.0.2.1").replace("AUTHENTICATION_LOGIN","ALL_API")))
                .isInstanceOf(IllegalArgumentException.class);
    }
    private static String command(String target){return """
            {"event_id":"8c076718-81de-52cc-baaa-ed9293ccb75b","schema_name":"sentinel.response-command.event","schema_version":1,"event_type":"RESPONSE_COMMAND",
            "command_id":"8c076718-81de-52cc-baaa-ed9293ccb75b","issued_at":"2026-08-10T10:00:00Z","campaign_id":"52d73618-9767-5278-89be-15900499c38f","campaign_revision":3,
            "source_campaign_event_id":"0e0b0f2a-d237-5ff2-9f75-a82e2d73cadd","tenant_id":"40000000-0000-0000-0000-000000000001","action":"STRICT_RATE_LIMIT","target_type":"SOURCE_IP","target_value":"%s",
            "scope":"AUTHENTICATION_LOGIN","limit":1,"window_seconds":60,"ttl_seconds":900,"reason_codes":["CRITICAL_RISK"]}
            """.formatted(target);}
}
