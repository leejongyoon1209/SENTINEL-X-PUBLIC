package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.time.Duration;
import java.util.*;
import org.apache.kafka.clients.admin.*;
import org.apache.kafka.common.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Actual metadata handler, Kafka Admin API only, no broker or consumer. */
class OwnerBoundsTests {
    @TempDir java.nio.file.Path temp;
    FiniteCaptureScope scope(String id) {
        return new FiniteCaptureScope(FiniteCaptureScope.VERSION,"OBSERVED_SYSTEM_TELEMETRY",
            TelemetryTestSupport.RUN_ID.toString(),"11111111-1111-4111-8111-111111111111","b".repeat(64),"a".repeat(64),
            "SYNTHETIC","localhost:1","SYNTHETIC_CLUSTER",List.of(new FiniteCaptureScope.Range("sentinel.telemetry.v2.auth",0,id,0,0)),
            TelemetryTestSupport.spec().pseudonymEpochs(),temp.resolve("absent").toString(),
            "2026-09-01T09:59:00Z","2026-09-01T11:00:00Z",30000,32,1048576,65536,100,1000);
    }
    @Test void realAdminPathPinsIdentityAndUsesReadCommittedBounds() throws Exception {
        var admin=mock(Admin.class);var cluster=mock(DescribeClusterResult.class);
        when(admin.describeCluster()).thenReturn(cluster);when(cluster.clusterId()).thenReturn(KafkaFuture.completedFuture("SYNTHETIC_CLUSTER"));
        var topic=mock(TopicDescription.class);Uuid id=Uuid.randomUuid();String name="sentinel.telemetry.v2.auth";
        when(topic.topicId()).thenReturn(id);when(topic.partitions()).thenReturn(List.of(new TopicPartitionInfo(0,Node.noNode(),List.of(),List.of())));
        var topics=mock(DescribeTopicsResult.class);when(admin.describeTopics(anyCollection())).thenReturn(topics);
        when(topics.allTopicNames()).thenReturn(KafkaFuture.completedFuture(Map.of(name,topic)));
        var first=mock(ListOffsetsResult.class);var last=mock(ListOffsetsResult.class);var tp=new TopicPartition(name,0);
        var beginning=mock(ListOffsetsResult.ListOffsetsResultInfo.class);var ending=mock(ListOffsetsResult.ListOffsetsResultInfo.class);
        when(beginning.offset()).thenReturn(5L);when(ending.offset()).thenReturn(10L);
        when(first.all()).thenReturn(KafkaFuture.completedFuture(Map.of(tp,beginning)));
        when(last.all()).thenReturn(KafkaFuture.completedFuture(Map.of(tp,ending)));
        when(admin.listOffsets(anyMap(),any(ListOffsetsOptions.class))).thenReturn(first,last);
        var result=LocalOwnerBounds.observe(scope(id.toString()),admin,System.nanoTime()+Duration.ofSeconds(5).toNanos());
        assertThat(result).containsEntry("commits",0).containsEntry("groups",0).containsEntry("brokerAuthenticity","NOT_INDEPENDENTLY_AUTHENTICATED");
        var options=org.mockito.ArgumentCaptor.forClass(ListOffsetsOptions.class);
        verify(admin,times(2)).listOffsets(anyMap(),options.capture());
        assertThat(options.getAllValues()).allMatch(o->o.isolationLevel()==IsolationLevel.READ_COMMITTED);
        verify(admin).describeCluster();verify(admin).describeTopics(List.of(name));
        verifyNoMoreInteractions(admin); // Includes no offset-alteration/group mutation API.
    }
    @Test void clusterMismatchStopsBeforeTopicOrOffsetObservation() {
        var admin=mock(Admin.class);var cluster=mock(DescribeClusterResult.class);
        when(admin.describeCluster()).thenReturn(cluster);when(cluster.clusterId()).thenReturn(KafkaFuture.completedFuture("OTHER"));
        assertThatThrownBy(()->LocalOwnerBounds.observe(scope("A".repeat(22)),admin,System.nanoTime()+Duration.ofSeconds(5).toNanos()))
            .isInstanceOf(IllegalArgumentException.class);
        verify(admin).describeCluster();verifyNoMoreInteractions(admin);
        assertThat(temp.resolve("absent")).doesNotExist();
    }
}
