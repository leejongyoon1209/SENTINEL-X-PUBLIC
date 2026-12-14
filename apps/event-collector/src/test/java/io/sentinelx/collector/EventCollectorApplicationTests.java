package io.sentinelx.collector;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = {"management.health.kafka.enabled=false", "management.endpoint.health.group.readiness.include=readinessState"})
public class EventCollectorApplicationTests { @Test void contextLoads() {} }
