package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerGroupMetadata;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.core.ConsumerFactory;

/** Adversarial local boundary schedules, never a real client or broker. */
class C2BoundaryTests {
    @TempDir Path temp;
    static final TopicPartition TP=new TopicPartition("sentinel.telemetry.v2.auth",0);
    static final CollectorDeliveryLedger.Partition PART=new CollectorDeliveryLedger.Partition(TP.topic(),0);
    static final Duration TIMEOUT=Duration.ofSeconds(1);
    static final UUID RUN=UUID.fromString("11111111-1111-4111-8111-111111111111");
    Consumer<String,byte[]> raw,wrapped;
    CollectorDeliveryLedger ledger;
    CollectorCommitFence fence;
    AtomicBoolean owned=new AtomicBoolean(true);

    @SuppressWarnings("unchecked") void setup() throws Exception {
        ledger=new CollectorDeliveryLedger(new CollectorDeliveryLedger.Scope(RUN,UUID.randomUUID(),"a".repeat(64),"b".repeat(64),
                Map.of(PART,new CollectorDeliveryLedger.Interval(10,12))),temp.resolve("b2"),Clock.systemUTC(),100);
        raw=mock(Consumer.class);
        when(raw.assignment()).thenReturn(Set.of(TP));
        when(raw.groupMetadata()).thenReturn(generation(7));
        when(raw.poll(any(Duration.class))).thenReturn(ConsumerRecords.empty());
        ConsumerFactory<String,byte[]> original=mock(ConsumerFactory.class);
        when(original.getConfigurationProperties()).thenReturn(Map.of("enable.auto.commit",false));
        when(original.createConsumer(any(),any(),any(),any())).thenReturn(raw);
        var factory=new ConcurrentKafkaListenerContainerFactory<String,byte[]>();factory.setConsumerFactory(original);
        CollectorLedgerContainerPolicy.prepareFactory(factory,ledger);
        fence=CollectorCommitFence.install(factory,ledger,()->{if(!owned.get())throw new CollectionIntegrityException("SYNTHETIC_ROOT_RETIRED");},temp.resolve("c2"),Clock.systemUTC());
        wrapped=(Consumer<String,byte[]>)(Consumer<?,?>)factory.getConsumerFactory().createConsumer("group","client","0",new Properties());
        wrapped.poll(Duration.ofMillis(1));
    }
    ConsumerGroupMetadata generation(int value) {return new ConsumerGroupMetadata("synthetic-group",value,"synthetic-member",Optional.empty());}
    CollectorDeliveryLedger.Delivery observe(long offset,boolean stored) {
        var delivery=ledger.observe(new ConsumerRecord<String,byte[]>(TP.topic(),0,offset,"synthetic",new byte[0]),RUN);
        delivery.storeIntent();
        if(stored)delivery.stored(Map.of("schema_bundle_sha256","a".repeat(64),"collection_run_id",RUN.toString()));
        return delivery;
    }
    void ack(CollectorDeliveryLedger.Delivery delivery,long next) {
        delivery.acknowledge(()->wrapped.commitSync(Map.of(TP,new OffsetAndMetadata(next)),TIMEOUT));
    }
    void noSubmission() {verify(raw,never()).commitSync(anyMap(),any(Duration.class));}
    String journal() throws Exception {
        var out=new StringBuilder();try(var paths=Files.list(temp.resolve("c2"))) {
            for(var path:paths.sorted().toList())out.append(Files.readString(path));
        }return out.toString();
    }
    @Test void validTwoOffsetDurablePrefixHasTwoSourceObservedBoundaryCrossings() throws Exception {
        setup();ack(observe(10,true),11);ack(observe(11,true),12);
        verify(raw,times(2)).commitSync(anyMap(),eq(TIMEOUT));
        var originals=fence.sealOriginal();assertThat(originals).hasSize(6);
        assertThat(journal()).contains("CALL_RETURNED","UNVERIFIED").doesNotContain("BROKER_COMMIT_SNAPSHOT");
        assertThatThrownBy(()->wrapped.commitSync(Map.of(TP,new OffsetAndMetadata(13)),TIMEOUT)).hasMessage("C2_FENCE_UNAVAILABLE");
    }
    @Test void missingEarlierOffsetDoesNotBecomeEligible() throws Exception {
        setup();var later=observe(11,true);
        assertThatThrownBy(()->ack(later,12)).hasMessage("B2_UNRESOLVED_PREFIX");noSubmission();
    }
    @Test void pendingEarlierCompletionCannotBeCoveredByLaterOffset() throws Exception {
        setup();observe(10,false);var later=observe(11,true);
        assertThatThrownBy(()->ack(later,12)).hasMessage("B2_UNRESOLVED_PREFIX");noSubmission();
    }
    @Test void incompleteDispositionNeverReachesCommit() throws Exception {
        setup();var delivery=observe(10,false);
        assertThatThrownBy(()->ack(delivery,11)).hasMessage("B2_ACK_NOT_ELIGIBLE");noSubmission();
    }
    @Test void generationChangeBeforeSubmissionRejectsWithoutCallingRawCommit() throws Exception {
        setup();var delivery=observe(10,true);when(raw.groupMetadata()).thenReturn(generation(8));
        assertThatThrownBy(()->ack(delivery,11)).hasMessage("C2_COMMIT_FAILED");noSubmission();
        assertThat(journal()).contains("REJECTED","C2_GENERATION_CHANGED").doesNotContain("COMMIT_INTENT");
        assertThatThrownBy(fence::sealOriginal).hasMessage("C2_ORIGINAL_INVALID");
    }
    @Test void partitionHandoffRejectsBeforeSubmission() throws Exception {
        setup();var delivery=observe(10,true);when(raw.assignment()).thenReturn(Set.of());
        assertThatThrownBy(()->ack(delivery,11)).hasMessage("C2_COMMIT_FAILED");noSubmission();
    }
    @Test void delayedStoreAfterRevocationCannotAuthorizeCommit() throws Exception {
        setup();var delivery=observe(10,false);ledger.revoke(PART);
        delivery.stored(Map.of("schema_bundle_sha256","a".repeat(64),"collection_run_id",RUN.toString()));
        assertThatThrownBy(()->ack(delivery,11)).hasMessage("B2_ACK_NOT_ELIGIBLE");noSubmission();
    }
    @Test void ownershipLossInsideSubmittedCallIsUnknownNotPreSubmissionRejection() throws Exception {
        setup();var delivery=observe(10,true);
        doAnswer(call->{ledger.revoke(PART);return null;}).when(raw).commitSync(anyMap(),any(Duration.class));
        assertThatThrownBy(()->ack(delivery,11)).hasMessage("C2_COMMIT_FAILED");
        verify(raw).commitSync(anyMap(),eq(TIMEOUT));assertThat(journal()).contains("COMMIT_INTENT","CALL_UNKNOWN").doesNotContain("CALL_RETURNED");
    }
    @Test void timeoutCannotBeRetriedOrSealedAndJournalDoesNotPersistSecretMessage() throws Exception {
        setup();var delivery=observe(10,true);
        doThrow(new org.apache.kafka.common.errors.TimeoutException("SYNTHETIC_PASSWORD_DO_NOT_PERSIST")).when(raw).commitSync(anyMap(),any(Duration.class));
        assertThatThrownBy(()->ack(delivery,11)).hasMessage("C2_COMMIT_FAILED");
        assertThatThrownBy(()->ack(delivery,11)).hasMessage("B2_ACK_NOT_ELIGIBLE");
        verify(raw,times(1)).commitSync(anyMap(),eq(TIMEOUT));
        assertThat(journal()).contains("CALL_UNKNOWN").doesNotContain("SYNTHETIC_PASSWORD_DO_NOT_PERSIST");
        assertThatThrownBy(fence::sealOriginal).hasMessage("C2_ORIGINAL_INVALID");
    }
    @Test void duplicateCommitWithinSameAckCannotReuseAuthorization() throws Exception {
        setup();var delivery=observe(10,true);
        assertThatThrownBy(()->delivery.acknowledge(()->{
            wrapped.commitSync(Map.of(TP,new OffsetAndMetadata(11)),TIMEOUT);
            wrapped.commitSync(Map.of(TP,new OffsetAndMetadata(11)),TIMEOUT);
        })).hasMessage("C2_COMMIT_FAILED");
        verify(raw,times(1)).commitSync(anyMap(),eq(TIMEOUT));
    }
    @Test void originalIntentCollisionIsPreservedWithoutSubmission() throws Exception {
        setup();var delivery=observe(10,true);var collision=temp.resolve("c2/000002.json");
        Files.writeString(collision,"SYNTHETIC retained partial");
        assertThatThrownBy(()->ack(delivery,11)).hasMessage("C2_COMMIT_FAILED");noSubmission();
        assertThat(Files.readString(collision)).isEqualTo("SYNTHETIC retained partial");
    }
    @Test void rootRetirementPreventsCommitAtBoundary() throws Exception {
        setup();var delivery=observe(10,true);owned.set(false);
        assertThatThrownBy(()->ack(delivery,11)).hasMessage("C2_COMMIT_FAILED");noSubmission();
    }
    @Test void emptyMapAndNoBoundaryAckAreNotSuccess() throws Exception {
        setup();var delivery=observe(10,true);
        assertThatThrownBy(()->delivery.acknowledge(()->{})).hasMessage("C2_ACK_WITHOUT_COMMIT");noSubmission();
        assertThatThrownBy(fence::sealOriginal).hasMessage("C2_ORIGINAL_INVALID");
    }
    @Test void tamperedOriginalCannotSealEvenWhenLocalCallReturned() throws Exception {
        setup();ack(observe(10,true),11);
        Files.writeString(temp.resolve("c2/000003.json"),"SYNTHETIC tamper");
        assertThatThrownBy(fence::sealOriginal).hasMessage("C2_ORIGINAL_INVALID");
    }
    @ParameterizedTest @ValueSource(strings={"sync0","sync-time","sync-map","sync-map-time","async0","async-callback","async-map"})
    void everyCommitOverloadRefusesAnEmptyAuthorization(String method) throws Exception {
        setup();var offsets=Map.of(TP,new OffsetAndMetadata(11));
        org.apache.kafka.clients.consumer.OffsetCommitCallback callback=mock(org.apache.kafka.clients.consumer.OffsetCommitCallback.class);
        assertThatThrownBy(()->{
            switch(method) {
                case "sync0" -> wrapped.commitSync();
                case "sync-time" -> wrapped.commitSync(TIMEOUT);
                case "sync-map" -> wrapped.commitSync(offsets);
                case "sync-map-time" -> wrapped.commitSync(offsets,TIMEOUT);
                case "async0" -> wrapped.commitAsync();
                case "async-callback" -> wrapped.commitAsync(callback);
                case "async-map" -> wrapped.commitAsync(offsets,callback);
                default -> throw new IllegalArgumentException("synthetic test case");
            }
        }).hasMessage("C2_COMMIT_FAILED");
        assertThat(mockingDetails(raw).getInvocations()).noneMatch(call->call.getMethod().getName().startsWith("commit"));
        verifyNoInteractions(callback);
    }
    @Test void concurrentOwnershipChangeIsUnknownEvenWhileLocalRevocationWaitsForMutex() throws Exception {
        setup();var delivery=observe(10,true);
        var metadata=new java.util.concurrent.atomic.AtomicReference<>(generation(7));
        when(raw.groupMetadata()).thenAnswer(call->metadata.get());
        var changed=new java.util.concurrent.CountDownLatch(1);
        var actor=new java.util.concurrent.atomic.AtomicReference<Thread>();
        doAnswer(call->{
            Thread revoker=new Thread(()->{
                // Represents independently changing ownership, not broker proof.
                metadata.set(generation(8));changed.countDown();ledger.revoke(PART);
            },"c2-offline-revoker");
            actor.set(revoker);revoker.start();
            assertThat(changed.await(5,java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            return null;
        }).when(raw).commitSync(anyMap(),any(Duration.class));
        try {
            assertThatThrownBy(()->ack(delivery,11)).hasMessage("C2_COMMIT_FAILED");
        } finally {
            if(actor.get()!=null) {actor.get().join(5000);assertThat(actor.get().isAlive()).isFalse();}
        }
        verify(raw,times(1)).commitSync(anyMap(),eq(TIMEOUT));
        assertThat(journal()).contains("CALL_UNKNOWN").doesNotContain("CALL_RETURNED");
    }
    @Test void competingThreadCannotStealAnActiveAckAuthorization() throws Exception {
        setup();var delivery=observe(10,true);
        var attempted=new java.util.concurrent.CountDownLatch(1);
        var rejected=new java.util.concurrent.atomic.AtomicReference<Throwable>();
        var actor=new java.util.concurrent.atomic.AtomicReference<Thread>();
        doAnswer(call->{
            Thread competitor=new Thread(()->{
                attempted.countDown();
                try {wrapped.commitSync(Map.of(TP,new OffsetAndMetadata(11)),TIMEOUT);}
                catch(RuntimeException failure) {rejected.set(failure);}
            },"c2-offline-competing-commit");
            actor.set(competitor);competitor.start();
            assertThat(attempted.await(5,java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            return null;
        }).when(raw).commitSync(anyMap(),any(Duration.class));
        try {ack(delivery,11);}
        finally {if(actor.get()!=null){actor.get().join(5000);assertThat(actor.get().isAlive()).isFalse();}}
        assertThat(rejected.get()).isInstanceOf(CollectionIntegrityException.class).hasMessage("C2_COMMIT_FAILED");
        verify(raw,times(1)).commitSync(anyMap(),eq(TIMEOUT));
        assertThatThrownBy(fence::sealOriginal).hasMessage("C2_ORIGINAL_INVALID");
    }
}
