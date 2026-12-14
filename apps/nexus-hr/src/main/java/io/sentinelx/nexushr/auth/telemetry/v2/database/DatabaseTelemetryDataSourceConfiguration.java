package io.sentinelx.nexushr.auth.telemetry.v2.database;

import javax.sql.DataSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods=false)
public class DatabaseTelemetryDataSourceConfiguration {
    @Bean static BeanPostProcessor databaseTelemetryDataSourcePostProcessor(ObjectProvider<DatabaseTelemetryObserver> observer,ObjectProvider<SqlNormalizer> normalizer){return new BeanPostProcessor(){
        @Override public Object postProcessAfterInitialization(Object bean,String beanName){if(bean instanceof DataSource dataSource&&!(bean instanceof DatabaseTelemetryDataSource))return new DatabaseTelemetryDataSource(dataSource,observer::getObject,normalizer.getObject());return bean;}};}
}
