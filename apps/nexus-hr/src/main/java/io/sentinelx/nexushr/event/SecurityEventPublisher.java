package io.sentinelx.nexushr.event;

public interface SecurityEventPublisher {
    void publish(SecurityApplicationEvent event);
}
