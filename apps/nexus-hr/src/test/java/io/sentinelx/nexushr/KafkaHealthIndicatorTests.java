package io.sentinelx.nexushr;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.kafka.clients.admin.AdminClient;
import org.apache.kafka.clients.admin.DescribeClusterResult;
import org.apache.kafka.common.KafkaFuture;
import org.junit.jupiter.api.Test;
import org.springframework.boot.health.contributor.Status;
import org.springframework.kafka.core.KafkaAdmin;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.Mockito.*;

class KafkaHealthIndicatorTests {
    @Test void actualSpringKafkaAdminSslPropertiesReachHealthClient() {
        var config=Map.<String,Object>of("bootstrap.servers","kafka:9092","security.protocol","SSL",
                "ssl.truststore.location","SYNTHETIC-TRUST","ssl.keystore.location","SYNTHETIC-KEY");
        var client=mock(AdminClient.class);var cluster=mock(DescribeClusterResult.class);
        when(client.describeCluster()).thenReturn(cluster);
        when(cluster.clusterId()).thenReturn(KafkaFuture.completedFuture("synthetic-cluster"));
        try(var creation=mockStatic(AdminClient.class)){
            creation.when(()->AdminClient.create(anyMap())).thenAnswer(call->{
                Map<String,Object> received=call.getArgument(0);
                assertThat(received).containsAllEntriesOf(config).containsEntry("request.timeout.ms",3000)
                        .containsEntry("default.api.timeout.ms",3000);
                return client;
            });
            assertThat(new KafkaHealthIndicator(new KafkaAdmin(config)).health().getStatus()).isEqualTo(Status.UP);
        }
        verify(client).close(Duration.ofSeconds(3));
    }
    @Test void ordinaryPlaintextConfigAndDefensiveCopyRemainSupported(){
        var source=new HashMap<String,Object>();source.put("bootstrap.servers","localhost:9092");
        var seen=new AtomicReference<Map<String,Object>>();
        var indicator=new KafkaHealthIndicator(source,p->{seen.set(p);throw new IllegalStateException("SENSITIVE");});
        source.put("security.protocol","UNEXPECTED");
        var health=indicator.health();
        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(seen.get()).doesNotContainKey("security.protocol");
        assertThat(health.getDetails().toString()).doesNotContain("SENSITIVE");
    }
    @Test void brokerFailureClosesOwnedClientWithoutSecretDetails(){
        var client=mock(AdminClient.class);
        when(client.describeCluster()).thenThrow(new IllegalStateException("SECRET"));
        var health=new KafkaHealthIndicator(Map.of(),p->client).health();
        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(health.getDetails().toString()).doesNotContain("SECRET");
        verify(client).close(Duration.ofSeconds(3));
    }
    @Test void cleanupFailureCannotReportHealthy(){
        var client=mock(AdminClient.class);var cluster=mock(DescribeClusterResult.class);
        when(client.describeCluster()).thenReturn(cluster);
        when(cluster.clusterId()).thenReturn(KafkaFuture.completedFuture("synthetic-cluster"));
        doThrow(new IllegalStateException("SECRET")).when(client).close(Duration.ofSeconds(3));
        var health=new KafkaHealthIndicator(Map.of(),p->client).health();
        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(health.getDetails()).containsEntry("cleanup","FAILED");
        assertThat(health.getDetails().toString()).doesNotContain("SECRET");
    }
    @Test void primaryFailureSurvivesCleanupFailure(){
        var client=mock(AdminClient.class);
        when(client.describeCluster()).thenThrow(new IllegalArgumentException("SECRET"));
        doThrow(new IllegalStateException("SECRET")).when(client).close(Duration.ofSeconds(3));
        assertThat(new KafkaHealthIndicator(Map.of(),p->client).health().getDetails())
                .containsEntry("reason","IllegalArgumentException").containsEntry("cleanup","FAILED");
    }
}
