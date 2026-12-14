package io.sentinelx.nexushr.response;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${nexus.response.enforcement-enabled:true}")
public class ResponseCommandListener {
    private static final Logger log=LoggerFactory.getLogger(ResponseCommandListener.class);
    private final ResponseCommandParser parser; private final RedisResponseEnforcement enforcement;
    private final ResponseResultPersistenceService persistence;
    public ResponseCommandListener(ResponseCommandParser parser,RedisResponseEnforcement enforcement,
            ResponseResultPersistenceService persistence){
        this.parser=parser;this.enforcement=enforcement;this.persistence=persistence;
    }
    @KafkaListener(topics="${nexus.response.command-topic}",groupId="${nexus.response.consumer-group}")
    public void receive(String payload,Acknowledgment acknowledgment){
        ResponseCommand command;
        try{command=parser.parse(payload);}catch(IllegalArgumentException exception){
            log.warn("Skipping invalid response command failureType={}",exception.getClass().getSimpleName());acknowledgment.acknowledge();return;
        }
        EnforcementResult applied=enforcement.apply(command);
        try{
            persistence.persist(command,applied);
            acknowledgment.acknowledge();
            log.info("Response command result durably recorded commandId={} action={} result={}",command.commandId(),command.action(),applied.result());
        }catch(Exception exception){throw new IllegalStateException("response result persistence failed",exception);}
    }
}
