package io.sentinelx.nexushr;

import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetryDataSource;

@Configuration(proxyBeanMethods = false)
public class FlywayConfiguration {
    @Bean
    static BeanFactoryPostProcessor entityManagerDependsOnFlyway() {
        return beanFactory -> {
            if (beanFactory.containsBeanDefinition("entityManagerFactory")) {
                beanFactory.getBeanDefinition("entityManagerFactory").setDependsOn("flyway");
            }
        };
    }

    @Bean(initMethod = "migrate")
    @ConditionalOnProperty(name = "sentinel.flyway.enabled", matchIfMissing = true)
    Flyway flyway(DataSource dataSource) {
        return Flyway.configure().dataSource(DatabaseTelemetryDataSource.unwrapDelegate(dataSource)).locations("classpath:db/migration").load();
    }
}
