package io.sentinelx.nexushr.response;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

class RedisResponseEnforcementTests {
    private static final UUID TENANT=UUID.fromString("40000000-0000-0000-0000-000000000001");
    @Test void disabledFeatureDoesNotTouchRedis(){
        var redis=mock(StringRedisTemplate.class);var service=new RedisResponseEnforcement(redis,Clock.systemUTC(),properties(false));
        assertThat(service.check(TENANT,"192.0.2.1").allowed()).isTrue();verifyNoInteractions(redis);
    }
    @Test void lookupFailureIsExplicitlyFailOpen(){
        var redis=mock(StringRedisTemplate.class);when(redis.opsForHash()).thenThrow(new IllegalStateException("offline"));
        var service=new RedisResponseEnforcement(redis,Clock.systemUTC(),properties(true));
        assertThat(service.check(TENANT,"192.0.2.1").allowed()).isTrue();
    }
    @Test void commandStoreFailureIsNeverReportedApplied(){
        var redis=mock(StringRedisTemplate.class);when(redis.execute(
                org.mockito.ArgumentMatchers.any(),org.mockito.ArgumentMatchers.anyList(),org.mockito.ArgumentMatchers.<String[]>any()))
                .thenThrow(new IllegalStateException("offline"));
        var service=new RedisResponseEnforcement(redis,Clock.systemUTC(),properties(true));UUID id=UUID.randomUUID();
        var command=new ResponseCommand(id,id,Instant.now(),UUID.randomUUID(),1,TENANT,"STRICT_RATE_LIMIT","192.0.2.1",1,60,900,List.of("CRITICAL_RISK"));
        assertThat(service.apply(command).result()).isEqualTo("FAILED");
    }
    @Test void existingExecutionIsRestoredBeforeExpiredCommandInterpretation(){
        var redis=mock(StringRedisTemplate.class);var executed=Instant.parse("2026-08-10T13:00:00Z");
        @SuppressWarnings("unchecked") ValueOperations<String,String> values=mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(values);when(values.get(org.mockito.ArgumentMatchers.anyString())).thenReturn(
                "APPLIED|STRICT_RATE_LIMIT|1786367700|POLICY_APPLIED|1786366800|"+TENANT+"|SOURCE_IP|192.0.2.1|AUTHENTICATION_LOGIN");
        var service=new RedisResponseEnforcement(redis,Clock.fixed(Instant.parse("2026-08-10T13:30:00Z"),java.time.ZoneOffset.UTC),properties(true));
        UUID id=UUID.randomUUID();var expired=new ResponseCommand(id,id,executed,UUID.randomUUID(),1,TENANT,
                "STRICT_RATE_LIMIT","192.0.2.1",1,60,900,List.of("CRITICAL_RISK"));
        var result=service.apply(expired);
        assertThat(result.result()).isEqualTo("APPLIED");
        assertThat(result.reasonCode()).isEqualTo("POLICY_APPLIED");
        assertThat(result.executedAt()).isEqualTo(executed);
    }
    private static ResponseEnforcementProperties properties(boolean enabled){return new ResponseEnforcementProperties(enabled,
            "sentinel.response.commands","sentinel.response.results","test",Duration.ofSeconds(5),Duration.ofHours(24),
            true,Duration.ofSeconds(1),50);}
}
