package io.sentinelx.core.response;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
@ConditionalOnExpression("${sentinel.response.policy-enabled:true} && ${sentinel.response.result-consumer-enabled:true}")
public class ResponseResultListener {
    private static final Logger log=LoggerFactory.getLogger(ResponseResultListener.class);
    private final ObjectMapper mapper;
    private final ResponseRepository repository;
    public ResponseResultListener(ObjectMapper mapper, ResponseRepository repository) {
        this.mapper = mapper; this.repository = repository;
    }

    @KafkaListener(topics = "${sentinel.response.result-topic}", groupId = "${sentinel.response.result-consumer-group}")
    @Transactional
    public void receive(String payload, Acknowledgment acknowledgment) {
        ParsedResult parsed;
        try {
            JsonNode root = mapper.readTree(payload);
            if (!"sentinel.response-result.event".equals(text(root, "schema_name"))
                    || integer(root, "schema_version") != 1 || !"RESPONSE_RESULT".equals(text(root, "event_type"))) {
                throw new IllegalArgumentException("unsupported response result");
            }
            String result=text(root,"result");
            if (!Set.of("APPLIED", "NOOP", "FAILED").contains(result)) throw new IllegalArgumentException("invalid result");
            JsonNode expiry=root.get("expires_at");
            parsed=new ParsedResult(UUID.fromString(text(root,"event_id")),UUID.fromString(text(root,"command_id")),
                    result,text(root,"effective_action"),Instant.parse(text(root,"executed_at")),
                    expiry==null||expiry.isNull()?null:Instant.parse(expiry.asText()),text(root,"reason_code"));
        } catch (RuntimeException exception) {
            log.warn("Skipping invalid response result failureType={}",exception.getClass().getSimpleName());
            acknowledgment.acknowledge();
            return;
        }
        repository.insertResult(payload,parsed.eventId(),parsed.commandId(),parsed.result(),parsed.action(),
                parsed.executedAt(),parsed.expiresAt(),parsed.reason());
        acknowledgment.acknowledge();
    }
    private static String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.get(field);
        if (value == null || !value.isTextual() || value.asText().isBlank()) throw new IllegalArgumentException(field);
        return value.asText();
    }
    private static int integer(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.get(field);
        if (value == null || !value.isIntegralNumber()) throw new IllegalArgumentException(field);
        return value.intValue();
    }
    private record ParsedResult(UUID eventId,UUID commandId,String result,String action,
            Instant executedAt,Instant expiresAt,String reason){}
}
