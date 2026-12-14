package io.sentinelx.core;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = {"spring.autoconfigure.exclude=org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration,org.springframework.boot.flyway.autoconfigure.FlywayAutoConfiguration", "sentinel.flyway.enabled=false", "sentinel.campaign.enabled=false", "sentinel.campaign.consumer-enabled=false", "sentinel.campaign.close-sweep-enabled=false", "sentinel.response.policy-enabled=false", "sentinel.console.enabled=false", "management.health.kafka.enabled=false", "management.health.redis.enabled=false", "management.endpoint.health.group.readiness.include=readinessState"})
public class SentinelCoreApplicationTests { @Test void contextLoads() {} }
