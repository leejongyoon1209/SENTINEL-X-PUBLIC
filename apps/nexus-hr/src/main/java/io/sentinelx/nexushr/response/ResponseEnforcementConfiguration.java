package io.sentinelx.nexushr.response;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ResponseEnforcementProperties.class)
@EnableScheduling
public class ResponseEnforcementConfiguration {}
