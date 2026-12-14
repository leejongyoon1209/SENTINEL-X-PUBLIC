package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.DescribeClusterResult;
import org.apache.kafka.clients.admin.DescribeTopicsResult;
import org.apache.kafka.clients.admin.TopicDescription;
import org.apache.kafka.common.KafkaFuture;
import org.apache.kafka.common.TopicPartitionInfo;
import org.apache.kafka.common.Uuid;
import org.apache.kafka.common.internals.KafkaFutureImpl;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Actual packaged adapter and Kafka futures; descriptive Admin responses are injected, no broker. */
class CaptureIdentityTests {
    @TempDir Path temp;
    FiniteCaptureTests fixture() {var f=new FiniteCaptureTests();f.temp=temp;return f;}
    static <T> KafkaFuture<T> failed(Throwable cause) {
        var future=new KafkaFutureImpl<T>();future.completeExceptionally(cause);return future;
    }
    @ParameterizedTest @ValueSource(strings={"valid","mismatch","null","missing_topic","topic_id","partition",
        "tls","authentication","authorization","exception","kafka_timeout","delay","interrupted","runtime",
        "slow_create","expiry","close_failure","primary_and_close_failure","configuration","consumer_failure"})
    void realAdapterClassifiesAndClosesWithoutConsumerOnFailure(String mode) throws Exception {
        var scope=fixture().scope(0);var config=new java.util.HashMap<>(fixture().authority().authorize(scope));
        config.put("ssl.keystore.location","SYNTHETIC_KEYSTORE");config.put("ssl.truststore.location","SYNTHETIC_TRUSTSTORE");
        config.put("ssl.keystore.password","DO_NOT_EXPORT_SYNTHETIC_SECRET");
        var admin=mock(Admin.class);var cluster=mock(DescribeClusterResult.class);var topics=mock(DescribeTopicsResult.class);
        var description=mock(TopicDescription.class);
        when(description.topicId()).thenReturn(Uuid.fromString(scope.ranges().get(0).topicId()));
        when(description.partitions()).thenReturn(List.of(new TopicPartitionInfo(mode.equals("partition")?1:0,null,List.of(),List.of())));
        if(mode.equals("topic_id"))when(description.topicId()).thenReturn(Uuid.randomUuid());
        when(admin.describeCluster()).thenReturn(cluster);when(admin.describeTopics(anyCollection())).thenReturn(topics);
        when(topics.allTopicNames()).thenReturn(KafkaFuture.completedFuture(mode.equals("missing_topic")?Map.of():Map.of(scope.ranges().get(0).topic(),description)));
        KafkaFuture<String> response=KafkaFuture.completedFuture(mode.equals("mismatch")?"OTHER":mode.equals("null")?null:scope.clusterId());
        switch(mode) {
            case "tls" -> response=failed(new javax.net.ssl.SSLHandshakeException("DO_NOT_EXPORT_SYNTHETIC_SECRET"));
            case "authentication" -> response=failed(new org.apache.kafka.common.errors.AuthenticationException("DO_NOT_EXPORT_SYNTHETIC_SECRET"));
            case "authorization" -> response=failed(new org.apache.kafka.common.errors.ClusterAuthorizationException("DO_NOT_EXPORT_SYNTHETIC_SECRET"));
            case "exception","primary_and_close_failure" -> response=failed(new IllegalStateException("DO_NOT_EXPORT_SYNTHETIC_SECRET"));
            case "kafka_timeout" -> response=failed(new org.apache.kafka.common.errors.TimeoutException("DO_NOT_EXPORT_SYNTHETIC_SECRET"));
            case "delay","interrupted" -> response=new KafkaFutureImpl<>();
            default -> { }
        }
        when(cluster.clusterId()).thenReturn(response);
        if(mode.equals("runtime"))when(admin.describeCluster()).thenThrow(new IllegalStateException("DO_NOT_EXPORT_SYNTHETIC_SECRET"));
        if(mode.equals("close_failure") || mode.equals("primary_and_close_failure"))
            doThrow(new IllegalStateException("DO_NOT_EXPORT_SYNTHETIC_SECRET")).when(admin).close(any(Duration.class));
        if(mode.equals("configuration"))config.put("group.id","FORBIDDEN");
        var ticks=new AtomicLong();var opened=new AtomicBoolean();var created=new AtomicBoolean();
        var input=mock(KafkaCaptureInput.class);var checks=new java.util.concurrent.atomic.AtomicInteger();
        var budget=mode.equals("delay")?Duration.ofMillis(1):Duration.ofSeconds(1);
        if(mode.equals("interrupted"))Thread.currentThread().interrupt();
        try {
            var result=KafkaCaptureInput.open(scope,config,budget,p->{
                created.set(true);
                assertThat(p).containsEntry("security.protocol","SSL").containsEntry("ssl.endpoint.identification.algorithm","https")
                    .containsEntry("request.timeout.ms",4000).containsEntry("default.api.timeout.ms",5000)
                    .containsEntry("ssl.keystore.password","DO_NOT_EXPORT_SYNTHETIC_SECRET");
                if(mode.equals("slow_create"))ticks.set(1_000_000_001L);
                return admin;
            },p->{
                if(mode.equals("consumer_failure"))throw new IllegalStateException("DO_NOT_EXPORT_SYNTHETIC_SECRET");
                opened.set(true);assertThat(p).containsEntry("enable.auto.commit",false).doesNotContainKey("group.id");return input;
            },ticks::get,()->{
                if(mode.equals("expiry") && checks.incrementAndGet()>=3)throw new IllegalStateException("DO_NOT_EXPORT_SYNTHETIC_SECRET");
            });
            assertThat(mode).isEqualTo("valid");assertThat(result).isSameAs(input);assertThat(opened).isTrue();
            verify(admin).close(Duration.ofMillis(scope.closeMillis()));
        } catch(CollectionIntegrityException failure) {
            assertThat(mode).isNotEqualTo("valid");assertThat(opened).isFalse();
            var expected=switch(mode) {
                case "mismatch","topic_id","partition" -> "IDENTITY_MISMATCH";
                case "null","missing_topic" -> "MISSING_IDENTITY";
                case "tls" -> "TLS";case "authentication" -> "AUTHENTICATION";case "authorization" -> "AUTHORIZATION";
                case "exception","primary_and_close_failure" -> "FUTURE_FAILURE";
                case "kafka_timeout" -> "KAFKA_TIMEOUT";case "delay","slow_create" -> "DEADLINE";
                case "expiry" -> "AUTHORITY_REJECTED";case "configuration" -> "CONFIGURATION";
                case "interrupted" -> "INTERRUPTED";default -> "UNEXPECTED_RUNTIME";
            };
            assertThat(failure.identityDiagnostic().category().name()).isEqualTo(expected);
            assertThat(failure.identityDiagnostic().fields().toString()).doesNotContain("DO_NOT_EXPORT_SYNTHETIC_SECRET","SYNTHETIC_KEYSTORE");
            if(created.get())verify(admin).close(Duration.ofMillis(scope.closeMillis()));
            if(mode.equals("primary_and_close_failure"))assertThat(failure.getSuppressed()).hasSize(1);
            if(mode.equals("consumer_failure"))assertThat(failure.getMessage()).isEqualTo("CAPTURE_CONSUMER_CREATION_FAILED");
            if(mode.equals("slow_create"))verify(admin,never()).describeCluster();
            if(mode.equals("interrupted"))assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {Thread.interrupted();}
        assertThat(mockingDetails(admin).getInvocations().stream().map(i->i.getMethod().getName()))
            .allMatch(name->List.of("describeCluster","describeTopics","close").contains(name));
    }
    @Test void actualKafkaAdminRejectsInvalidSslBeforeAnyNetworkClient() throws Exception {
        var mapper=FiniteCaptureScope.mapper();
        var node=(tools.jackson.databind.node.ObjectNode)mapper.valueToTree(fixture().scope(0));
        node.put("bootstrapServers","127.0.0.1:1");
        var scope=mapper.treeToValue(node,FiniteCaptureScope.class);
        var config=new java.util.HashMap<>(fixture().authority().authorize(scope));
        config.put("ssl.keystore.location",temp.resolve("NONEXISTENT_SYNTHETIC_ONLY.p12").toString());
        config.put("ssl.keystore.type","NO_SUCH_KEYSTORE_TYPE");
        assertThatThrownBy(()->KafkaCaptureInput.open(scope,config,Duration.ofSeconds(1),Admin::create,
            ignored->{throw new AssertionError("CONSUMER_BEFORE_IDENTITY");},System::nanoTime,()->{}))
            .isInstanceOfSatisfying(CollectionIntegrityException.class,e->{
                assertThat(e.identityDiagnostic().phase()).isEqualTo(CaptureIdentityDiagnostic.Phase.ADMIN_CREATE);
                assertThat(e.identityDiagnostic().category()).isEqualTo(CaptureIdentityDiagnostic.Category.CONFIGURATION);
                assertThat(e.identityDiagnostic().fields().toString()).doesNotContain("NONEXISTENT_SYNTHETIC_ONLY");
            });
    }
    @Test void oldOneSecondColdStartupFailsButBoundedFiveSecondAdmissionSucceeds() throws Exception {
        for(int budget:List.of(1000,5000)) {
            var scope=fixture().scope(0);var admin=mock(Admin.class);var cluster=mock(DescribeClusterResult.class);
            var topics=mock(DescribeTopicsResult.class);var description=mock(TopicDescription.class);
            when(admin.describeCluster()).thenReturn(cluster);when(cluster.clusterId()).thenReturn(KafkaFuture.completedFuture(scope.clusterId()));
            when(admin.describeTopics(anyCollection())).thenReturn(topics);
            when(description.topicId()).thenReturn(Uuid.fromString(scope.ranges().get(0).topicId()));
            when(description.partitions()).thenReturn(List.of(new TopicPartitionInfo(0,null,List.of(),List.of())));
            when(topics.allTopicNames()).thenReturn(KafkaFuture.completedFuture(Map.of(scope.ranges().get(0).topic(),description)));
            var ticks=new AtomicLong();var opened=new AtomicBoolean();
            try {
                KafkaCaptureInput.open(scope,fixture().authority().authorize(scope),Duration.ofMillis(budget),
                    config->{ticks.set(1_100_000_000L);return admin;},config->{opened.set(true);return mock(KafkaCaptureInput.class);},ticks::get,()->{});
                assertThat(budget).isEqualTo(5000);assertThat(opened).isTrue();
            } catch(CollectionIntegrityException error) {
                assertThat(budget).isEqualTo(1000);assertThat(opened).isFalse();
                assertThat(error.identityDiagnostic().category()).isEqualTo(CaptureIdentityDiagnostic.Category.DEADLINE);
            }
            verify(admin).close(Duration.ofMillis(scope.closeMillis()));
        }
    }
    @Test void unresolvedIdentityFutureCannotWaitPastRevocation() throws Exception {
        var scope=fixture().scope(0);var admin=mock(Admin.class);var cluster=mock(DescribeClusterResult.class);
        when(admin.describeCluster()).thenReturn(cluster);when(cluster.clusterId()).thenReturn(new KafkaFutureImpl<>());
        var checks=new java.util.concurrent.atomic.AtomicInteger();
        assertThatThrownBy(()->KafkaCaptureInput.open(scope,fixture().authority().authorize(scope),Duration.ofSeconds(5),
            config->admin,config->{throw new AssertionError("CONSUMER_AFTER_EXPIRY");},System::nanoTime,
            ()->{if(checks.incrementAndGet()>=4)throw new IllegalStateException("EXPIRED");}))
            .isInstanceOfSatisfying(CollectionIntegrityException.class,e->
                assertThat(e.identityDiagnostic().category()).isEqualTo(CaptureIdentityDiagnostic.Category.AUTHORITY_REJECTED));
        verify(admin).close(Duration.ofMillis(scope.closeMillis()));
        verify(admin,never()).describeTopics(anyCollection());
    }
    @Test void realDriverPersistsStructuredCauseAndCannotReuseFailedRoot() throws Exception {
        var f=fixture();var scope=f.scope(0);var admin=mock(Admin.class);var cluster=mock(DescribeClusterResult.class);
        when(admin.describeCluster()).thenReturn(cluster);
        when(cluster.clusterId()).thenReturn(failed(new javax.net.ssl.SSLHandshakeException("DO_NOT_EXPORT_SYNTHETIC_SECRET")));
        doThrow(new IllegalStateException("DO_NOT_EXPORT_SYNTHETIC_SECRET")).when(admin).close(any(Duration.class));
        assertThatThrownBy(()->f.driver().capture(scope,f.authority(),(s,p,b)->KafkaCaptureInput.open(s,p,b,
            ignored->admin,ignored->{throw new AssertionError("CONSUMER");},System::nanoTime,()->{}),f.cancelled))
            .hasMessage("CAPTURE_BROKER_IDENTITY_UNKNOWN");
        assertThat(f.receipts()).contains("identity_diagnostic","CLUSTER","TLS","root_reusable",
            "secondary_identity_diagnostics","ADMIN_CLOSE").doesNotContain("DO_NOT_EXPORT_SYNTHETIC_SECRET");
        assertThat(temp.resolve("workspace/roots").resolve(scope.runId()).resolve("capture-export")).doesNotExist();
        assertThatThrownBy(()->ResearchCollectorRoot.provisionCapture(Path.of(scope.workspace()),scope.digest()))
            .isInstanceOf(java.nio.file.FileAlreadyExistsException.class);
    }
}
