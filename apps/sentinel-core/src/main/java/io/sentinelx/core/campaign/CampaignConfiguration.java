package io.sentinelx.core.campaign;

import java.time.Clock;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

@Configuration(proxyBeanMethods = false)
@EnableScheduling
@EnableConfigurationProperties(CampaignProperties.class)
public class CampaignConfiguration {
    @Bean
    Clock campaignClock() {
        return Clock.systemUTC();
    }
}
