package io.sentinelx.core.response;

import java.time.Instant;
import org.springframework.stereotype.Service;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

@Service
@ConditionalOnProperty(name="sentinel.response.policy-enabled", matchIfMissing=true)
public class ResponseService {
    private final ResponseRepository repository;
    private final ResponsePolicy policy;
    private final ResponseProperties properties;
    private final ObjectMapper mapper;
    public ResponseService(ResponseRepository repository, ResponsePolicy policy, ResponseProperties properties, ObjectMapper mapper) {
        this.repository = repository; this.policy = policy; this.properties = properties; this.mapper = mapper;
    }

    @Transactional
    public boolean process(CampaignSnapshot campaign, Instant now) {
        if (repository.decisionExists(campaign.eventId())) return false;
        ResponseDecision decision = policy.decide(campaign, now);
        repository.insertDecision(decision);
        for (String target : decision.targets()) {
            ResponseCommand command = ResponseCommand.from(decision, target, properties);
            repository.insertCommand(command, mapper.writeValueAsString(command), properties.outputTopic());
        }
        return true;
    }
}
