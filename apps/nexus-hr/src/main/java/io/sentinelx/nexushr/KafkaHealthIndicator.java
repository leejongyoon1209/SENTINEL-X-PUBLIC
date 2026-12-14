package io.sentinelx.nexushr;

import java.util.Map;
import java.util.HashMap;
import java.time.Duration;
import java.util.function.Function;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.apache.kafka.clients.admin.AdminClient;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;
import org.springframework.kafka.core.KafkaAdmin;

@Component("kafka")
public final class KafkaHealthIndicator implements HealthIndicator {
    private final Map<String,Object> configuration;
    private final Function<Map<String,Object>,AdminClient> factory;
    @Autowired
    public KafkaHealthIndicator(KafkaAdmin kafkaAdmin){this(kafkaAdmin.getConfigurationProperties(),AdminClient::create);}
    KafkaHealthIndicator(Map<String,Object> properties,Function<Map<String,Object>,AdminClient> factory){
        var bounded=new HashMap<String,Object>(properties);
        bounded.put(AdminClientConfig.REQUEST_TIMEOUT_MS_CONFIG,3000);
        bounded.put(AdminClientConfig.DEFAULT_API_TIMEOUT_MS_CONFIG,3000);
        configuration=Map.copyOf(bounded);this.factory=factory;
    }
    @Override public Health health(){
        AdminClient admin=null;Health result;
        try{
            admin=factory.apply(configuration);
            result=Health.up().withDetail("clusterId",admin.describeCluster().clusterId().get(3, TimeUnit.SECONDS)).build();
        }catch(InterruptedException exception){Thread.currentThread().interrupt();result=Health.down().withDetail("reason","InterruptedException").build();}
        catch(ExecutionException|TimeoutException|RuntimeException exception){result=Health.down().withDetail("reason",exception.getClass().getSimpleName()).build();}
        if(admin!=null)try{admin.close(Duration.ofSeconds(3));}
        catch(RuntimeException exception){result=Health.down().withDetails(result.getDetails()).withDetail("cleanup","FAILED").build();}
        return result;
    }
}
