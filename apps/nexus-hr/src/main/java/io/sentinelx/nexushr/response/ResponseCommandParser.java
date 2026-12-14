package io.sentinelx.nexushr.response;

import io.sentinelx.nexushr.auth.telemetry.ClientAddressResolver;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
public class ResponseCommandParser {
    private static final Set<String> FIELDS = Set.of("event_id","schema_name","schema_version","event_type",
            "command_id","issued_at","campaign_id","campaign_revision","source_campaign_event_id","tenant_id",
            "action","target_type","target_value","scope","limit","window_seconds","ttl_seconds","reason_codes");
    private final ObjectMapper mapper;
    public ResponseCommandParser(ObjectMapper mapper) { this.mapper = mapper; }
    public ResponseCommand parse(String payload) {
        try {
            JsonNode root = mapper.readTree(payload);
            var names = new HashSet<String>(); root.propertyNames().forEach(names::add);
            if (!FIELDS.equals(names)) throw new IllegalArgumentException("unexpected command fields");
            constant(root,"schema_name","sentinel.response-command.event"); integer(root,"schema_version",1);
            constant(root,"event_type","RESPONSE_COMMAND"); constant(root,"target_type","SOURCE_IP");
            constant(root,"scope","AUTHENTICATION_LOGIN");
            String action = text(root,"action");
            if (!Set.of("TEMPORARY_RATE_LIMIT","STRICT_RATE_LIMIT").contains(action)) throw new IllegalArgumentException("action");
            String target = ClientAddressResolver.canonicalAddress(text(root,"target_value"))
                    .orElseThrow(() -> new IllegalArgumentException("target_value"));
            int limit = positive(root,"limit"); int window = positive(root,"window_seconds"); int ttl = positive(root,"ttl_seconds");
            JsonNode reasons = root.get("reason_codes");
            if (reasons == null || !reasons.isArray() || reasons.isEmpty()) throw new IllegalArgumentException("reason_codes");
            var reasonCodes = new ArrayList<String>(); reasons.forEach(reason -> reasonCodes.add(reason.asText()));
            return new ResponseCommand(UUID.fromString(text(root,"event_id")), UUID.fromString(text(root,"command_id")),
                    Instant.parse(text(root,"issued_at")), UUID.fromString(text(root,"campaign_id")),
                    positive(root,"campaign_revision"), UUID.fromString(text(root,"tenant_id")), action, target,
                    limit, window, ttl, reasonCodes);
        } catch (IllegalArgumentException exception) { throw exception; }
        catch (RuntimeException exception) { throw new IllegalArgumentException("invalid response command", exception); }
    }
    private static String text(JsonNode n,String f){ JsonNode v=n.get(f); if(v==null||!v.isTextual()||v.asText().isBlank())throw new IllegalArgumentException(f);return v.asText();}
    private static int positive(JsonNode n,String f){JsonNode v=n.get(f);if(v==null||!v.isIntegralNumber()||v.intValue()<=0)throw new IllegalArgumentException(f);return v.intValue();}
    private static void integer(JsonNode n,String f,int e){if(positive(n,f)!=e)throw new IllegalArgumentException(f);}
    private static void constant(JsonNode n,String f,String e){if(!e.equals(text(n,f)))throw new IllegalArgumentException(f);}
}
