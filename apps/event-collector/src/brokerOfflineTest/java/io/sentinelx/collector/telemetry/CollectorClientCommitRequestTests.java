package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.lang.reflect.Field;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.apache.kafka.clients.GroupRebalanceConfig;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.clients.consumer.RangeAssignor;
import org.apache.kafka.clients.consumer.internals.AbstractCoordinator;
import org.apache.kafka.clients.consumer.internals.AutoOffsetResetStrategy;
import org.apache.kafka.clients.consumer.internals.ConsumerCoordinator;
import org.apache.kafka.clients.consumer.internals.ConsumerMetadata;
import org.apache.kafka.clients.consumer.internals.ConsumerNetworkClient;
import org.apache.kafka.clients.consumer.internals.RequestFuture;
import org.apache.kafka.clients.consumer.internals.SubscriptionState;
import org.apache.kafka.common.Cluster;
import org.apache.kafka.common.Node;
import org.apache.kafka.common.metrics.Metrics;
import org.apache.kafka.common.requests.AbstractRequest;
import org.apache.kafka.common.requests.OffsetCommitRequest;
import org.apache.kafka.common.utils.LogContext;
import org.apache.kafka.common.utils.Time;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/** Real request construction; injected coordinator state, no join, polling loop or socket. */
class CollectorClientCommitRequestTests {
    static void field(Object object,String name,Object value) throws Exception {
        Field field=AbstractCoordinator.class.getDeclaredField(name);field.setAccessible(true);field.set(object,value);
    }
    void verifyRequest(boolean grouped,int expectedGeneration,String expectedMember) throws Exception {
        var log=new LogContext();var subscriptions=new SubscriptionState(log,AutoOffsetResetStrategy.EARLIEST);
        if(grouped) {
            subscriptions.subscribe(Set.of(C2BoundaryTests.TP.topic()),Optional.empty());
            subscriptions.assignFromSubscribed(Set.of(C2BoundaryTests.TP));
        } else subscriptions.assignFromUser(Set.of(C2BoundaryTests.TP));
        var network=mock(ConsumerNetworkClient.class);var metadata=mock(ConsumerMetadata.class);
        when(metadata.fetch()).thenReturn(Cluster.empty());
        when(network.send(any(Node.class),any(AbstractRequest.Builder.class))).thenReturn(new RequestFuture<>());
        try(var metrics=new Metrics()) {
            var coordinator=new ConsumerCoordinator(
                    new GroupRebalanceConfig(30000,30000,3000,"synthetic-group",Optional.empty(),"",100,1000),
                    log,network,List.of(new RangeAssignor()),metadata,subscriptions,metrics,"synthetic",
                    Time.SYSTEM,false,5000,null,false,Optional.empty());
            field(coordinator,"coordinator",new Node(1,"synthetic.invalid",1));
            var generation=Class.forName(AbstractCoordinator.class.getName()+"$Generation")
                    .getDeclaredConstructor(int.class,String.class,String.class);
            generation.setAccessible(true);
            field(coordinator,"generation",generation.newInstance(7,"synthetic-member","range"));
            Class<?> state=Class.forName(AbstractCoordinator.class.getName()+"$MemberState");
            Object stable=java.util.Arrays.stream(state.getEnumConstants()).filter(v->v.toString().equals("STABLE")).findFirst().orElseThrow();
            field(coordinator,"state",stable);
            var method=ConsumerCoordinator.class.getDeclaredMethod("sendOffsetCommitRequest",Map.class);
            method.setAccessible(true);
            method.invoke(coordinator,Map.of(C2BoundaryTests.TP,new OffsetAndMetadata(11)));
            @SuppressWarnings("rawtypes") var captor=ArgumentCaptor.forClass(AbstractRequest.Builder.class);
            verify(network).send(any(Node.class),captor.capture());
            var request=(OffsetCommitRequest)captor.getValue().build((short)9);
            assertThat(request.data().generationIdOrMemberEpoch()).isEqualTo(expectedGeneration);
            assertThat(request.data().memberId()).isEqualTo(expectedMember);
            assertThat(request.data().topics().get(0).partitions().get(0).committedOffset()).isEqualTo(11);
            // Closing real coordinator would run network shutdown; no loop was started here.
        }
    }
    @Test void subscribedRequestCarriesActualStableClientGeneration() throws Exception {
        verifyRequest(true,7,"synthetic-member");
    }
    @Test void manualAssignmentDiscardsInjectedGroupGeneration() throws Exception {
        verifyRequest(false,-1,"");
    }
}
