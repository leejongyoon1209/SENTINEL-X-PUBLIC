package io.sentinelx.nexushr.response;

public interface ResponseResultOutboxTransport {
    void publish(ResponseResultRepository.PendingResult result);
}
