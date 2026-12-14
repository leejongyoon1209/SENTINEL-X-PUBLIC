package io.sentinelx.nexushr.response;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

@Service
public class ResponseResultPersistenceService {
    private final ResponseResultRepository repository;
    private final ResponseEnforcementProperties properties;
    private final ObjectMapper mapper;

    public ResponseResultPersistenceService(ResponseResultRepository repository,
            ResponseEnforcementProperties properties, ObjectMapper mapper) {
        this.repository=repository; this.properties=properties; this.mapper=mapper;
    }

    @Transactional
    public void persist(ResponseCommand command, EnforcementResult result) {
        String payload=mapper.writeValueAsString(ResponseResultEvent.from(command,result));
        repository.insertResultAndOutbox(command,result,properties.resultTopic(),payload);
    }
}
