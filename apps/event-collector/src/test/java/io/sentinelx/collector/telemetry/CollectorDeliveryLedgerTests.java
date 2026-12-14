package io.sentinelx.collector.telemetry;

import static io.sentinelx.collector.telemetry.TelemetryTestSupport.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.kafka.support.Acknowledgment;

class CollectorDeliveryLedgerTests {
    @TempDir Path temp;
    static final String TOPIC = "sentinel.telemetry.v2.auth";
    private CollectorDeliveryLedger ledger(int limit) throws IOException {
        return ledger(limit,20);
    }
    private CollectorDeliveryLedger ledger(int limit,long end,String... topics) throws IOException {
        Map<CollectorDeliveryLedger.Partition,CollectorDeliveryLedger.Interval> intervals=new java.util.HashMap<>();
        for(String topic:topics.length==0?new String[]{TOPIC,"sentinel.telemetry.v2.http-request","sentinel.telemetry.v2.http-response"}:topics)
            intervals.put(new CollectorDeliveryLedger.Partition(topic,0),new CollectorDeliveryLedger.Interval(10,end));
        return new CollectorDeliveryLedger(new CollectorDeliveryLedger.Scope(RUN_ID,
                UUID.fromString("11111111-1111-4111-8111-111111111111"), "a".repeat(64),
                CanonicalJson.sha256(MAPPER.readTree(Files.readString(Path.of("../../tools/research-v2/f1-runtime-preflight/b2-scope-synthetic.json")))),
                intervals),
                temp.resolve("ledger"), Clock.fixed(INGEST, ZoneOffset.UTC), limit);
    }
    private static AuthCollectorProperties properties(Path storage) {
        return new AuthCollectorProperties(true,RUN_ID,storage,"a".repeat(64),"test",spec().startedAt(),
                "source-v2","run-epoch-001","actor-v2","run-epoch-001","account-v2","run-epoch-001","instance-v2","run-epoch-001",
                null,null,null,null,null,null,false);
    }
    private static ConsumerRecord<String,byte[]> record(String topic,long offset,byte[] bytes) {
        var record = new ConsumerRecord<String,byte[]>(topic,0,offset,"key",bytes);
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        return record;
    }
    private static byte[] scopedFixture(String name) {
        var node=fixtureNode(name);
        node.withObject("/correlation").put("tenant_id","11111111-1111-4111-8111-111111111111");
        return CanonicalJson.bytes(node);
    }
    private String journal() throws IOException {
        try(var files=Files.list(temp.resolve("ledger"))) {
            StringBuilder result=new StringBuilder();
            for(Path file:files.sorted().toList())result.append(Files.readString(file));
            return result.toString();
        }
    }
    private static Map<String,Object> proof() {
        return Map.of("schema_bundle_sha256","a".repeat(64),"collection_run_id",RUN_ID.toString());
    }

    @ParameterizedTest @ValueSource(strings={"auth.valid.json","http-request.valid.json","http-response.valid.json"})
    void realStoreReadbackPrecedesAckAndPreservesOriginalIdentity(String fixture) throws Exception {
        var node=fixtureNode(fixture);String source=node.path("telemetry_source").asText();
        String topic="sentinel.telemetry.v2."+source.toLowerCase(java.util.Locale.ROOT).replace('_','-');
        var ledger=ledger(100,11,topic);
        try(var store=new DurableCollectionStore(temp.resolve("store"),spec(),MAPPER)) {
            var core=new TelemetryCollectorCore(MAPPER,Clock.fixed(INGEST,ZoneOffset.UTC),spec(),store);
            var offsets=new OffsetEvidenceStore(temp.resolve("store"),RUN_ID,MAPPER,store);
            var ack=mock(Acknowledgment.class);
            doAnswer(call->{assertThat(journal()).contains("STORE_DURABLE","ACK_INTENT").doesNotContain("ACK_RETURNED");return null;}).when(ack).acknowledge();
            var record=record(topic,10,scopedFixture(fixture));
            if(source.equals("AUTH"))new KafkaAuthTelemetryListener(core,offsets,properties(temp.resolve("store")),ledger).receive(record,ack);
            else new KafkaHttpTelemetryListener(core,offsets,properties(temp.resolve("store")),ledger).receive(record,ack);
            verify(ack).acknowledge();
            assertThat(journal()).contains("ACK_RETURNED","UNVERIFIED",node.path("event_id").asText());
            assertThat(store.acceptedCount()).isEqualTo(1);
            assertThat(journal()).doesNotContain("password","Bearer","source_payload\"");
            // Retain original sidecar bytes for the source-to-P2 offline handoff.
            Path export=Path.of("build/b2-offline-fixtures").resolve(UUID.randomUUID().toString()).toAbsolutePath();
            Files.createDirectories(export);
            try(var paths=Files.list(temp.resolve("ledger"))) {
                for(Path path:paths.toList())Files.copy(path,export.resolve(path.getFileName()));
            }
            System.out.println("B2_OFFLINE_FIXTURE="+export);
        }
    }

    @Test void duplicatePhysicalOffsetIsAnotherDeliveryNotAnotherCanonicalEvent() throws Exception {
        var ledger=ledger(100);
        try(var store=new DurableCollectionStore(temp.resolve("store"),spec(),MAPPER)) {
            var core=new TelemetryCollectorCore(MAPPER,Clock.fixed(INGEST,ZoneOffset.UTC),spec(),store);
            var listener=new KafkaAuthTelemetryListener(core,new OffsetEvidenceStore(temp.resolve("store"),RUN_ID,MAPPER,store),properties(temp.resolve("store")),ledger);
            var ack=mock(Acknowledgment.class);var record=record(TOPIC,10,scopedFixture("auth.valid.json"));
            listener.receive(record,ack);listener.receive(record,ack);
            assertThat(store.acceptedCount()).isEqualTo(1);assertThat(store.duplicateCount()).isEqualTo(1);
            assertThat(journal()).contains("DUPLICATE","\"delivery_sequence\":2");verify(ack,times(2)).acknowledge();
        }
    }

    @ParameterizedTest @ValueSource(strings={"not-json","{}","{\"telemetry_source\":\"AUTH\",\"event_id\":\"bad\",\"password\":\"secret-example\"}"})
    void malformedInputHasPhysicalWitnessWithoutFabricatedUuidOrSecret(String input) throws Exception {
        var ledger=ledger(100);
        var delivery=ledger.observe(record(TOPIC,10,input.getBytes(java.nio.charset.StandardCharsets.UTF_8)),RUN_ID);
        assertThat(delivery).isNotNull();assertThat(journal()).contains("\"event_id\":null").doesNotContain("secret-example","password");
    }

    @Test void laterCompletionCannotAcknowledgeAcrossEarlierPendingOffsetConcurrent() throws Exception {
        var ledger=ledger(100);
        var first=ledger.observe(record(TOPIC,10,scopedFixture("auth.valid.json")),RUN_ID);
        var later=ledger.observe(record(TOPIC,11,scopedFixture("auth.valid.json")),RUN_ID);
        CountDownLatch completed=new CountDownLatch(1);AtomicBoolean rejected=new AtomicBoolean();
        Thread worker=new Thread(()->{later.storeIntent();later.stored(proof());
            try{later.acknowledge(()->{throw new AssertionError("crossed pending prefix");});}
            catch(CollectionIntegrityException expected){rejected.set(expected.getMessage().equals("B2_UNRESOLVED_PREFIX"));}
            finally{completed.countDown();}});
        worker.start();assertThat(completed.await(5,TimeUnit.SECONDS)).isTrue();worker.join(5000);
        assertThat(worker.isAlive()).isFalse();assertThat(rejected).isTrue();
        first.storeIntent();first.stored(proof());first.acknowledge(()->{});later.acknowledge(()->{});
    }

    @Test void unobservedInteriorOffsetIsNotAssumedBrokerNondata() throws Exception {
        var ledger=ledger(100);
        var later=ledger.observe(record(TOPIC,11,scopedFixture("auth.valid.json")),RUN_ID);later.stored(proof());
        assertThatThrownBy(()->later.acknowledge(()->{})).hasMessage("B2_UNRESOLVED_PREFIX");
    }

    @Test void revocationPermanentlyBlocksPendingAckAndReenrollment() throws Exception {
        var ledger=ledger(100);var delivery=ledger.observe(record(TOPIC,10,scopedFixture("auth.valid.json")),RUN_ID);
        delivery.stored(proof());
        new CollectorLedgerRebalanceListener(ledger).onPartitionsRevokedBeforeCommit(null,List.of(new TopicPartition(TOPIC,0)));
        assertThatThrownBy(()->delivery.acknowledge(()->{})).hasMessage("B2_ACK_NOT_ELIGIBLE");
        assertThatThrownBy(()->ledger.observe(record(TOPIC,10,new byte[0]),RUN_ID)).hasMessage("B2_PARTITION_REVOKED");
    }

    @Test void ackExceptionIsUnknownNotCommitAndPrimaryIsPreserved() throws Exception {
        var ledger=ledger(100);var delivery=ledger.observe(record(TOPIC,10,scopedFixture("auth.valid.json")),RUN_ID);delivery.stored(proof());
        var primary=new IllegalStateException("private synthetic failure");
        assertThatThrownBy(()->delivery.acknowledge(()->{throw primary;})).isSameAs(primary);
        assertThat(journal()).contains("ACK_UNKNOWN").doesNotContain("private synthetic failure","ACK_RETURNED");
    }

    @Test void ackPrimarySurvivesSecondaryResultJournalFailure() throws Exception {
        var ledger=ledger(4);var delivery=ledger.observe(record(TOPIC,10,scopedFixture("auth.valid.json")),RUN_ID);
        delivery.stored(proof());
        var primary=new IllegalStateException("private synthetic failure");
        assertThatThrownBy(()->delivery.acknowledge(()->{throw primary;})).isSameAs(primary);
        assertThat(primary.getSuppressed()).hasSize(1);
        assertThat(primary.getSuppressed()[0]).hasMessage("B2_LEDGER_UNAVAILABLE");
        assertThat(ledger.available()).isFalse();
        assertThat(journal()).contains("ACK_INTENT").doesNotContain("ACK_UNKNOWN","ACK_RETURNED","private synthetic failure");
    }

    @Test void ackReturnedButJournalCannotPersistDoesNotBecomeSuccessOrAllowRetry() throws Exception {
        var ledger=ledger(4);var delivery=ledger.observe(record(TOPIC,10,scopedFixture("auth.valid.json")),RUN_ID);
        delivery.stored(proof());var invoked=new AtomicBoolean();
        assertThatThrownBy(()->delivery.acknowledge(()->invoked.set(true))).hasMessage("B2_LEDGER_UNAVAILABLE");
        assertThat(invoked).isTrue();assertThat(ledger.available()).isFalse();
        assertThatThrownBy(()->delivery.acknowledge(()->{})).hasMessage("B2_ACK_NOT_ELIGIBLE");
    }

    @Test void ledgerFailureBeforeStorePreventsAllCoreAndAckEffects() throws Exception {
        var ledger=ledger(1);var core=mock(TelemetryCollectorCore.class);var offsets=mock(OffsetEvidenceStore.class);var ack=mock(Acknowledgment.class);
        assertThatThrownBy(()->new KafkaAuthTelemetryListener(core,offsets,properties(temp),ledger).receive(record(TOPIC,10,scopedFixture("auth.valid.json")),ack))
                .hasMessage("B2_LEDGER_UNAVAILABLE");
        verifyNoInteractions(core,ack);
    }

    @ParameterizedTest @ValueSource(strings={"BEFORE_STAGING","AFTER_STAGING","AFTER_CHECKSUM_PROMOTION","AFTER_PROMOTION","AFTER_REGISTRY"})
    void nativeStoreInterruptionNeverAcknowledges(String stage) throws Exception {
        var ledger=ledger(100);
        try(var store=new DurableCollectionStore(temp.resolve("store"),spec(),MAPPER,at->{if(at.name().equals(stage))throw new IOException("synthetic interruption");})) {
            var core=new TelemetryCollectorCore(MAPPER,Clock.fixed(INGEST,ZoneOffset.UTC),spec(),store);var ack=mock(Acknowledgment.class);
            assertThatThrownBy(()->new KafkaAuthTelemetryListener(core,new OffsetEvidenceStore(temp.resolve("store"),RUN_ID,MAPPER,store),properties(temp.resolve("store")),ledger)
                    .receive(record(TOPIC,10,scopedFixture("auth.valid.json")),ack)).isInstanceOf(CollectionIntegrityException.class);
            verifyNoInteractions(ack);assertThat(journal()).doesNotContain("ACK_INTENT");
        }
    }

    @Test void interruptedNativeSealCannotBeReopenedAsSuccessfulOrSalvaged() throws Exception {
        var ledger=ledger(100,11,TOPIC);
        Path storage=temp.resolve("store");Path nativeRoot;
        try(var store=new DurableCollectionStore(storage,spec(),MAPPER)) {
            nativeRoot=store.runRoot();
            var core=new TelemetryCollectorCore(MAPPER,Clock.fixed(INGEST,ZoneOffset.UTC),spec(),store);
            new KafkaAuthTelemetryListener(core,new OffsetEvidenceStore(storage,RUN_ID,MAPPER,store),properties(storage),ledger)
                    .receive(record(TOPIC,10,scopedFixture("auth.valid.json")),mock(Acknowledgment.class));
            // Disposable collision interrupts the real seal after FINALIZING persistence.
            Files.createDirectory(nativeRoot.resolve("manifest.json"));
            assertThatThrownBy(store::seal).isInstanceOf(CollectionIntegrityException.class);
            assertThat(store.status()).isEqualTo("FINALIZING");
            assertThat(nativeRoot.resolve("SHA256SUMS.txt")).doesNotExist();
            assertThatThrownBy(store::verifySealedArtifacts).hasMessageContaining("not sealed");
        }
        String original=journal();
        assertThatThrownBy(()->DurableCollectionStore.openForFinalization(storage,spec(),MAPPER))
                .isInstanceOf(CollectionIntegrityException.class).hasMessageContaining("unresolved");
        assertThat(journal()).isEqualTo(original);
    }

    @Test void scopeMismatchAndUsedOrUnsafeRootsReject() throws Exception {
        var ledger=ledger(100);
        assertThatThrownBy(()->ledger.observe(record(TOPIC,10,new byte[0]),UUID.randomUUID())).hasMessage("B2_RUN_BINDING");
        assertThatThrownBy(()->new CollectorDeliveryLedger(new CollectorDeliveryLedger.Scope(RUN_ID,UUID.randomUUID(),"a".repeat(64),"b".repeat(64),
                Map.of(new CollectorDeliveryLedger.Partition(TOPIC,0),new CollectorDeliveryLedger.Interval(10,20))),temp.resolve("ledger"),Clock.systemUTC(),100))
                .isInstanceOf(java.nio.file.FileAlreadyExistsException.class);
        assertThat(new CollectorDeliveryLedger().observe(record(TOPIC,10,new byte[0]),RUN_ID)).isNull();
    }

    @Test void dedicatedPolicyRefusesFrameworkRecoveryAckUntilPrepared() {
        var container=new org.springframework.kafka.listener.ContainerProperties(TOPIC);
        var errors=new CollectorLedgerContainerPolicy.GuardedErrorHandler();
        assertThatThrownBy(()->CollectorLedgerContainerPolicy.requirePrepared(container,errors)).hasMessage("B2_CONTAINER_POLICY_UNPREPARED");
        CollectorLedgerContainerPolicy.prepare(container,errors);
        CollectorLedgerContainerPolicy.requirePrepared(container,errors);
        assertThat(errors.isAckAfterHandle()).isFalse();assertThat(errors.commitRecoveryEnabled()).isFalse();
        errors.setCommitRecovered(true);
        assertThatThrownBy(()->CollectorLedgerContainerPolicy.requirePrepared(container,errors)).hasMessage("B2_CONTAINER_POLICY_UNPREPARED");
    }

    @ParameterizedTest @ValueSource(strings={"malformed","schema","tenant","foreign-run","invalid-uuid"})
    void realNativeQuarantineOrForeignEvidencePrecedesAck(String scenario) throws Exception {
        var ledger=ledger(100);
        try(var store=new DurableCollectionStore(temp.resolve("store"),spec(),MAPPER)) {
            var node=fixtureNode("auth.valid.json");node.withObject("/correlation").put("tenant_id","11111111-1111-4111-8111-111111111111");
            if(scenario.equals("schema"))node.put("source_schema_version","99.0.0");
            if(scenario.equals("tenant"))node.withObject("/correlation").put("tenant_id","99999999-9999-4999-8999-999999999999");
            if(scenario.equals("invalid-uuid"))node.put("event_id","bad");
            byte[] input=scenario.equals("malformed")?"not-json".getBytes(java.nio.charset.StandardCharsets.UTF_8):CanonicalJson.bytes(node);
            var record=record(TOPIC,10,input);
            if(scenario.equals("foreign-run")){record.headers().remove(KafkaAuthTelemetryListener.RUN_ID_HEADER);
                record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,"99999999-9999-4999-8999-999999999999".getBytes(java.nio.charset.StandardCharsets.US_ASCII));}
            var ack=mock(Acknowledgment.class);
            new KafkaAuthTelemetryListener(new TelemetryCollectorCore(MAPPER,Clock.fixed(INGEST,ZoneOffset.UTC),spec(),store),
                    new OffsetEvidenceStore(temp.resolve("store"),RUN_ID,MAPPER,store),properties(temp.resolve("store")),ledger).receive(record,ack);
            verify(ack).acknowledge();assertThat(store.acceptedCount()).isZero();
            assertThat(journal()).contains("QUARANTINED","STORE_DURABLE","ACK_RETURNED");
            assertThat(store.status()).isEqualTo(scenario.equals("foreign-run")?"COLLECTING":"REJECTED");
        }
    }

    @Test void conflictingSameIdRejectsNativeRunButRetainsPhysicalIdentityAndRawHash() throws Exception {
        var ledger=ledger(100);
        try(var store=new DurableCollectionStore(temp.resolve("store"),spec(),MAPPER)) {
            var core=new TelemetryCollectorCore(MAPPER,Clock.fixed(INGEST,ZoneOffset.UTC),spec(),store);
            var listener=new KafkaAuthTelemetryListener(core,new OffsetEvidenceStore(temp.resolve("store"),RUN_ID,MAPPER,store),properties(temp.resolve("store")),ledger);
            var ack=mock(Acknowledgment.class);byte[] first=scopedFixture("auth.valid.json");
            listener.receive(record(TOPIC,10,first),ack);
            var changed=MAPPER.readTree(first).deepCopy();((tools.jackson.databind.node.ObjectNode)changed).withObject("/payload").put("role","ADMIN");
            byte[] second=CanonicalJson.bytes(changed);listener.receive(record(TOPIC,11,second),ack);
            assertThat(store.status()).isEqualTo("REJECTED");assertThat(store.conflictCount()).isEqualTo(1);
            assertThat(journal()).contains("CONFLICT",CanonicalJson.sha256(second));
        }
    }

    @ParameterizedTest @ValueSource(strings={"canonical","registry"})
    void corruptNativeReadbackPreventsAck(String kind) throws Exception {
        var ledger=ledger(100);
        try(var store=new DurableCollectionStore(temp.resolve("store"),spec(),MAPPER)) {
            var core=spy(new TelemetryCollectorCore(MAPPER,Clock.fixed(INGEST,ZoneOffset.UTC),spec(),store));
            doAnswer(call->{IngestResult result=call.getArgument(0);Path path=result.evidencePath();
                if(kind.equals("registry")){String id=MAPPER.readTree(Files.readAllBytes(path)).path("event_id").asText();path=store.runRoot().resolve("registry/AUTH/"+id+".json");}
                Files.writeString(path,"tampered",java.nio.file.StandardOpenOption.TRUNCATE_EXISTING);return call.callRealMethod();}).when(core).deliveryProof(any());
            var ack=mock(Acknowledgment.class);
            assertThatThrownBy(()->new KafkaAuthTelemetryListener(core,new OffsetEvidenceStore(temp.resolve("store"),RUN_ID,MAPPER,store),properties(temp.resolve("store")),ledger)
                    .receive(record(TOPIC,10,scopedFixture("auth.valid.json")),ack)).isInstanceOf(RuntimeException.class);
            verifyNoInteractions(ack);assertThat(journal()).contains("PROCESSING_UNKNOWN").doesNotContain("ACK_INTENT");
        }
    }

    @Test void quarantineWriteFailureRetainsIntentAndNeverAcknowledges() throws Exception {
        var ledger=ledger(100);var store=mock(DurableCollectionStore.class);
        doThrow(new CollectionIntegrityException("synthetic quarantine storage failure")).when(store).quarantine(any(),any(),any(),any(),any(),any(),any());
        var core=new TelemetryCollectorCore(MAPPER,Clock.fixed(INGEST,ZoneOffset.UTC),spec(),store);var ack=mock(Acknowledgment.class);
        assertThatThrownBy(()->new KafkaAuthTelemetryListener(core,mock(OffsetEvidenceStore.class),properties(temp),ledger)
                .receive(record(TOPIC,10,"invalid".getBytes(java.nio.charset.StandardCharsets.UTF_8)),ack)).hasMessage("synthetic quarantine storage failure");
        verifyNoInteractions(ack);assertThat(journal()).contains("STORE_INTENT","PROCESSING_UNKNOWN").doesNotContain("STORE_DURABLE");
    }

    @Test void boundedCaptureRefusesMoreThanItsDeliveryBudget() throws Exception {
        var ledger=ledger(4096);var record=record(TOPIC,10,new byte[0]);
        for(int i=0;i<1024;i++)ledger.observe(record,RUN_ID);
        assertThatThrownBy(()->ledger.observe(record,RUN_ID)).hasMessage("B2_BACKPRESSURE");
    }
}
