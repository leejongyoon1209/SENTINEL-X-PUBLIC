package io.sentinelx.nexushr.response;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;

@Service
public class RedisResponseEnforcement {
    private static final Logger log = LoggerFactory.getLogger(RedisResponseEnforcement.class);
    private static final String APPLY = """
            local duplicate=redis.call('GET',KEYS[2])
            if duplicate then return {'DUPLICATE',duplicate} end
            local now=tonumber(ARGV[6])
            local executionTtl=tonumber(ARGV[10])
            if now >= tonumber(ARGV[9]) then
              local stored='NOOP|'..ARGV[2]..'||EXPIRED_COMMAND|'..ARGV[6]..'|'..ARGV[11]..'|'..ARGV[12]..'|'..ARGV[13]..'|'..ARGV[14]
              redis.call('SET',KEYS[2],stored,'EX',executionTtl)
              return {'NEW',stored}
            end
            local old=redis.call('HGET',KEYS[1],'strength')
            local oldStrength=tonumber(old or '0')
            local incoming=tonumber(ARGV[1])
            local requested=tonumber(ARGV[5])
            local existingTtl=redis.call('PTTL',KEYS[1])
            if oldStrength > incoming then
              local expires=tonumber(ARGV[6])+math.max(0,math.floor(existingTtl/1000))
              local stored='NOOP|'..redis.call('HGET',KEYS[1],'level')..'|'..expires..'|STRONGER_POLICY_ALREADY_ACTIVE|'..ARGV[6]..'|'..ARGV[11]..'|'..ARGV[12]..'|'..ARGV[13]..'|'..ARGV[14]
              redis.call('SET',KEYS[2],stored,'EX',executionTtl)
              return {'NEW',stored}
            end
            local effectiveTtl=math.max(requested,math.floor(math.max(0,existingTtl)/1000))
            redis.call('HSET',KEYS[1],'strength',ARGV[1],'level',ARGV[2],'max_attempts',ARGV[3],
              'window_seconds',ARGV[4],'campaign_id',ARGV[7],'command_id',ARGV[8],
              'applied_at',ARGV[6],'expires_at',tonumber(ARGV[6])+effectiveTtl)
            redis.call('PEXPIRE',KEYS[1],effectiveTtl*1000)
            local stored='APPLIED|'..ARGV[2]..'|'..(tonumber(ARGV[6])+effectiveTtl)..'|POLICY_APPLIED|'..ARGV[6]..'|'..ARGV[11]..'|'..ARGV[12]..'|'..ARGV[13]..'|'..ARGV[14]
            redis.call('SET',KEYS[2],stored,'EX',executionTtl)
            return {'NEW',stored}
            """;
    private static final String CHECK = """
            if redis.call('EXISTS',KEYS[1])==0 then return {1,0} end
            local maximum=tonumber(redis.call('HGET',KEYS[1],'max_attempts'))
            local count=redis.call('INCR',KEYS[2])
            if count==1 then redis.call('EXPIRE',KEYS[2],tonumber(ARGV[1])) end
            local retry=redis.call('TTL',KEYS[2])
            if count>maximum then return {0,math.max(1,retry)} end
            return {1,0}
            """;
    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> APPLY_SCRIPT = new DefaultRedisScript<>(APPLY, List.class);
    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> CHECK_SCRIPT = new DefaultRedisScript<>(CHECK, List.class);
    private final StringRedisTemplate redis;
    private final Clock clock;
    private final ResponseEnforcementProperties properties;
    public RedisResponseEnforcement(StringRedisTemplate redis, Clock clock, ResponseEnforcementProperties properties) {
        this.redis=redis; this.clock=clock; this.properties=properties;
    }

    @SuppressWarnings("unchecked")
    public EnforcementResult apply(ResponseCommand command) {
        Instant now=clock.instant();
        String policy=policyKey(command.tenantId(),command.targetValue());
        String dedup=executionKey(command.commandId());
        int strength="STRICT_RATE_LIMIT".equals(command.action())?2:1;
        try {
            String existing=redis.opsForValue().get(dedup);
            if(existing!=null)return restore(existing,command);
            List<Object> raw=redis.execute(APPLY_SCRIPT,List.of(policy,dedup),String.valueOf(strength),command.action(),
                    String.valueOf(command.limit()),String.valueOf(command.windowSeconds()),String.valueOf(command.ttlSeconds()),
                    String.valueOf(now.getEpochSecond()),command.campaignId().toString(),command.commandId().toString(),
                    String.valueOf(command.issuedAt().plusSeconds(command.ttlSeconds()).getEpochSecond()),
                    String.valueOf(properties.executionRecordTtl().toSeconds()),command.tenantId().toString(),
                    "SOURCE_IP",command.targetValue(),"AUTHENTICATION_LOGIN");
            if(raw==null||raw.size()<2)throw new IllegalStateException("empty Redis enforcement result");
            return restore(String.valueOf(raw.get(1)),command);
        } catch (RuntimeException exception) {
            log.error("Response enforcement application failed commandId={} failureType={}",command.commandId(),exception.getClass().getSimpleName());
            return new EnforcementResult("FAILED",command.action(),now,null,"ENFORCEMENT_STORE_UNAVAILABLE");
        }
    }

    private static EnforcementResult restore(String evidence,ResponseCommand command){
            String[] values=evidence.split("\\|",-1);
            if(values.length != 9 || !values[5].equals(command.tenantId().toString())
                    || !values[6].equals("SOURCE_IP") || !values[7].equals(command.targetValue())
                    || !values[8].equals("AUTHENTICATION_LOGIN")) {
                throw new IllegalStateException("response execution evidence identity mismatch");
            }
            return new EnforcementResult(values[0],values[1],Instant.ofEpochSecond(Long.parseLong(values[4])),
                    values[2].isBlank()?null:Instant.ofEpochSecond(Long.parseLong(values[2])),values[3]);
    }

    @SuppressWarnings("unchecked")
    public LoginRateLimitDecision check(UUID tenantId,String sourceIp) {
        if(!properties.enforcementEnabled())return LoginRateLimitDecision.allow();
        String policy=policyKey(tenantId,sourceIp);
        try {
            List<Object> state=redis.opsForHash().multiGet(policy,List.of("window_seconds"));
            if(state.isEmpty()||state.getFirst()==null)return LoginRateLimitDecision.allow();
            int window=Integer.parseInt(String.valueOf(state.getFirst()));
            long bucket=clock.instant().getEpochSecond()/window;
            List<Object> result=redis.execute(CHECK_SCRIPT,List.of(policy,policy+":counter:"+bucket),String.valueOf(window));
            if(result==null||result.size()<2)return LoginRateLimitDecision.allow();
            return new LoginRateLimitDecision(Long.parseLong(String.valueOf(result.getFirst()))==1,
                    Integer.parseInt(String.valueOf(result.get(1))));
        } catch(RuntimeException exception){
            log.warn("Login response-policy lookup failed open tenantId={} failureType={}",tenantId,exception.getClass().getSimpleName());
            return LoginRateLimitDecision.allow();
        }
    }
    public static String policyKey(UUID tenantId,String sourceIp){return "sentinel:response:login-rate-limit:"+tenantId+":"+sourceIp;}
    public static String executionKey(UUID commandId){return "sentinel:response:command-execution:"+commandId;}
}
