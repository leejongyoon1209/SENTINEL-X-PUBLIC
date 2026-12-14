package io.sentinelx.collector.telemetry;

import static io.sentinelx.collector.telemetry.TelemetryTestSupport.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.support.Acknowledgment;
import tools.jackson.databind.JsonNode;

class C1CollectorIntegrationTests {
    @TempDir Path temp;
    CollectorDeliveryLedger.Scope scope(CollectionRunSpec spec) {
        return new CollectorDeliveryLedger.Scope(spec.runId(),UUID.fromString("11111111-1111-4111-8111-111111111111"),
                spec.schemaBundleSha256(),"c".repeat(64),Map.of(new CollectorDeliveryLedger.Partition("sentinel.telemetry.v2.auth",0),
                new CollectorDeliveryLedger.Interval(10,11)));
    }
    ResearchCollectorRoot claim() throws Exception {
        Path workspace=temp.resolve("workspace"); ResearchCollectorRoot.provisionOffline(workspace,MAPPER);
        return ResearchCollectorRoot.claimOffline(workspace,spec(),scope(spec()),"d".repeat(64));
    }
    @Test void actualGuardedConstructorAndOffsetPathRejectBypass() throws Exception {
        try(var owned=claim();var store=DurableCollectionStore.openDedicatedOffline(owned,spec(),MAPPER)) {
            assertThat(Files.isRegularFile(store.runRoot().resolve("run.json"))).isTrue();
            assertThatThrownBy(()->new DurableCollectionStore(owned.path(),spec(),MAPPER)).hasMessage("C1_GUARDED_CAPABILITY_REQUIRED");
            assertThatThrownBy(()->DurableCollectionStore.openForFinalization(owned.path(),spec(),MAPPER)).hasMessage("C1_GUARDED_CAPABILITY_REQUIRED");
            assertThatThrownBy(()->new OffsetEvidenceStore(owned.path(),RUN_ID,MAPPER)).hasMessage("C1_GUARDED_CAPABILITY_REQUIRED");
            assertThatThrownBy(()->DurableCollectionStore.openDedicatedOffline(owned,spec(),MAPPER)).hasMessage("C1_CAPABILITY_REPLAY_OR_BINDING");
        }
    }
    @ParameterizedTest @ValueSource(strings={"empty","failed","retired","partial"})
    void neverAdoptsExistingResearchRoot(String state) throws Exception {
        Path workspace=temp.resolve("workspace");ResearchCollectorRoot.provisionOffline(workspace,MAPPER);
        Path root=workspace.resolve("roots").resolve(RUN_ID.toString());Files.createDirectory(root);
        if(!state.equals("empty"))Files.writeString(root.resolve(state+".json"),"SYNTHETIC retained");
        assertThatThrownBy(()->ResearchCollectorRoot.claimOffline(workspace,spec(),scope(spec()),"d".repeat(64)))
                .isInstanceOf(java.nio.file.FileAlreadyExistsException.class);
        assertThat(Files.exists(workspace.resolve("claims").resolve(RUN_ID.toString()))).isTrue();
        assertThatThrownBy(()->new DurableCollectionStore(root,spec(),MAPPER)).hasMessage("C1_GUARDED_CAPABILITY_REQUIRED");
        assertThat(Files.exists(root.resolve("runs"))).isFalse();
    }
    @Test void twoAtomicClaimantsHaveOneWinner() throws Exception {
        Path workspace=temp.resolve("workspace");ResearchCollectorRoot.provisionOffline(workspace,MAPPER);
        try(var executor=Executors.newFixedThreadPool(2)) {
            var tasks=new ArrayList<java.util.concurrent.Callable<ResearchCollectorRoot>>();
            for(int i=0;i<2;i++)tasks.add(()->{try{return ResearchCollectorRoot.claimOffline(workspace,spec(),scope(spec()),"d".repeat(64));}
                catch(java.nio.file.FileAlreadyExistsException expected){return null;}});
            int winners=0;
            for(var result:executor.invokeAll(tasks)){var value=result.get();if(value!=null){winners++;value.close();}}
            assertThat(winners).isEqualTo(1);
        }
    }
    @Test void interruptedClaimAndClosedCapabilityNeverResume() throws Exception {
        Path workspace=temp.resolve("workspace");ResearchCollectorRoot.provisionOffline(workspace,MAPPER);
        Files.createDirectory(workspace.resolve("claims").resolve(RUN_ID.toString()));
        assertThatThrownBy(()->ResearchCollectorRoot.claimOffline(workspace,spec(),scope(spec()),"d".repeat(64)))
                .isInstanceOf(java.nio.file.FileAlreadyExistsException.class);
        assertThat(Files.exists(workspace.resolve("roots").resolve(RUN_ID.toString()))).isFalse();
    }
    @Test void realJvmProcessesCannotClaimSameRoot() throws Exception {
        Path workspace=temp.resolve("workspace");ResearchCollectorRoot.provisionOffline(workspace,MAPPER);
        String classpath=System.getProperty("java.class.path");
        var command=List.of(Path.of(System.getProperty("java.home"),"bin","java.exe").toString(),"-cp",classpath,
                C1RootClaimProcess.class.getName(),workspace.toString());
        Process one=new ProcessBuilder(command).redirectErrorStream(true).start();
        Process two=null;
        try {
            two=new ProcessBuilder(command).redirectErrorStream(true).start();
            assertThat(one.waitFor(15,java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            assertThat(two.waitFor(15,java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            String first=new String(one.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);
            String second=new String(two.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);
            System.out.println("C1_JVM_CLAIMS="+first.trim()+";"+second.trim());
            assertThat(List.of(one.exitValue(),two.exitValue())).containsExactlyInAnyOrder(0,17);
        } finally {
            if(one.isAlive()){one.destroyForcibly();one.waitFor(5,java.util.concurrent.TimeUnit.SECONDS);}
            if(two!=null && two.isAlive()){two.destroyForcibly();two.waitFor(5,java.util.concurrent.TimeUnit.SECONDS);}
        }
    }
    @Test void failedConstructionRetainsRootAndReservation() throws Exception {
        try(var owned=claim()) {
            Files.writeString(owned.path().resolve("runs"),"SYNTHETIC obstruction");
            assertThatThrownBy(()->DurableCollectionStore.openDedicatedOffline(owned,spec(),MAPPER))
                    .isInstanceOf(CollectionIntegrityException.class);
            assertThat(Files.readString(owned.path().resolve("runs"))).isEqualTo("SYNTHETIC obstruction");
            assertThatThrownBy(()->DurableCollectionStore.openDedicatedOffline(owned,spec(),MAPPER))
                    .hasMessage("C1_CAPABILITY_REPLAY_OR_BINDING");
        }
    }
    @Test void closedStoreCannotMutateUsingRetainedCapability() throws Exception {
        try(var owned=claim()) {
            var store=DurableCollectionStore.openDedicatedOffline(owned,spec(),MAPPER);store.close();
            assertThatThrownBy(()->store.accept(canonical("auth.valid.json"))).hasMessage("C1_STORE_CLOSED_OR_UNOWNED");
            assertThatThrownBy(()->store.requireOffsetEvidenceWritable()).hasMessage("C1_STORE_CLOSED_OR_UNOWNED");
        }
    }
    @Test void dedicatedSealNeverRepairsMissingRegistryEvidence() throws Exception {
        try(var owned=claim();var store=DurableCollectionStore.openDedicatedOffline(owned,spec(),MAPPER)) {
            store.accept(canonical("auth.valid.json"));
            Path registry;
            try(var entries=Files.walk(store.runRoot().resolve("registry"))) {
                registry=entries.filter(Files::isRegularFile).findFirst().orElseThrow();
            }
            byte[] original=Files.readAllBytes(registry);
            Path retained=temp.resolve("synthetic-displaced-registry.json");
            Files.move(registry,retained);
            assertThatThrownBy(store::seal).hasMessage("sealed canonical evidence lacks registry entry");
            assertThat(Files.exists(registry)).isFalse();
            assertThat(Files.readAllBytes(retained)).isEqualTo(original);
            assertThat(Files.exists(store.runRoot().resolve("manifest.json"))).isFalse();
        }
    }
    @Test void pinnedRootMarkerCannotBeReplaced() throws Exception {
        try(var owned=claim()) {
            byte[] original=Files.readAllBytes(owned.path().resolve(ResearchCollectorRoot.ROOT_MARKER));
            // Windows ERROR_SHARING_VIOLATION (32) maps to FileSystemException,
            // not the AccessDeniedException used for ERROR_ACCESS_DENIED (5).
            assertThatThrownBy(()->Files.delete(owned.path().resolve(ResearchCollectorRoot.ROOT_MARKER)))
                    .isExactlyInstanceOf(java.nio.file.FileSystemException.class);
            assertThat(Files.readAllBytes(owned.path().resolve(ResearchCollectorRoot.ROOT_MARKER))).isEqualTo(original);
            owned.requireOwned();
        }
    }
    @Test void conflictingSpecCannotConsumeCapability() throws Exception {
        try(var owned=claim()) {
            var original=spec();
            var other=new CollectionRunSpec(UUID.randomUUID(),original.schemaBundleSha256(),original.collectorRevision(),
                    original.startedAt(),original.sourceTopics(),original.pseudonymEpochs());
            assertThatThrownBy(()->DurableCollectionStore.openDedicatedOffline(owned,other,MAPPER))
                    .hasMessage("C1_CAPABILITY_REPLAY_OR_BINDING");
            assertThat(Files.exists(owned.path().resolve("runs"))).isFalse();
        }
    }
    private DedicatedResearchCollector collector() throws Exception {
        var factory=new ConcurrentKafkaListenerContainerFactory<String,byte[]>();
        @SuppressWarnings("unchecked")
        var consumers=(org.springframework.kafka.core.ConsumerFactory<String,byte[]>)mock(org.springframework.kafka.core.ConsumerFactory.class);
        when(consumers.getConfigurationProperties()).thenReturn(Map.of("enable.auto.commit",false));
        factory.setConsumerFactory(consumers);
        return DedicatedResearchCollector.openOffline(claim(),spec(),MAPPER,Clock.fixed(INGEST,ZoneOffset.UTC),factory);
    }
    private ConsumerRecord<String,byte[]> authRecord(long offset) {
        var node=fixtureNode("auth.valid.json");node.withObject("/correlation").put("tenant_id","11111111-1111-4111-8111-111111111111");
        var record=new ConsumerRecord<String,byte[]>("sentinel.telemetry.v2.auth",0,offset,"synthetic",CanonicalJson.bytes(node));
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        return record;
    }
    @Test void outerSealInterruptionRetainsOriginalSidecarsWithoutSuccessInventory() throws Exception {
        try(var collector=collector()) {
            collector.receiveOffline(authRecord(10),mock(Acknowledgment.class));
            Path output=temp.resolve("partial-export");
            assertThatThrownBy(()->collector.sealDraft(output,()->{throw new java.io.IOException("synthetic interruption");}))
                    .isInstanceOf(java.io.IOException.class);
            assertThat(Files.isRegularFile(output.resolve("research-b2/000001.json"))).isTrue();
            assertThat(Files.isRegularFile(output.resolve("native/manifest.json"))).isTrue();
            assertThat(Files.exists(output.resolve("DRAFT-SHA256SUMS.txt"))).isFalse();
            assertThatThrownBy(()->collector.sealDraft(output)).hasMessage("C1_TERMINAL_NO_REPLAY");
        }
    }
    @Test void failedDeliveryCannotBeSalvagedByLaterGoodRecord() throws Exception {
        try(var collector=collector()) {
            var ack=mock(Acknowledgment.class);
            assertThatThrownBy(()->collector.receiveOffline(authRecord(9),ack)).hasMessage("B2_OFFSET_OUT_OF_SCOPE");
            verifyNoInteractions(ack);
            assertThatThrownBy(()->collector.receiveOffline(authRecord(10),ack)).hasMessage("C1_TERMINAL_NO_REPLAY");
            assertThatThrownBy(()->collector.sealDraft(temp.resolve("failed-export"))).hasMessage("C1_TERMINAL_NO_REPLAY");
        }
    }
    @Test void windowsJunctionDoesNotAdmitCollector() throws Exception {
        Path target=temp.resolve("target");Files.createDirectory(target);
        Path link=temp.resolve("junction");
        Process process=new ProcessBuilder("powershell.exe","-NoProfile","-NonInteractive","-Command",
                "New-Item -ItemType Junction -Path '"+link+"' -Target '"+target+"' | Out-Null").start();
        assertThat(process.waitFor(10,java.util.concurrent.TimeUnit.SECONDS)).isTrue();
        assertThat(process.exitValue()).isZero();
        assertThatThrownBy(()->ResearchCollectorRoot.provisionOffline(link.resolve("workspace"),MAPPER))
                .isInstanceOf(CollectionIntegrityException.class).hasMessage("C1_UNSAFE_ROOT");
        try(var entries=Files.list(target)) {assertThat(entries.toList()).isEmpty();}
    }
    @Test void originalB1PayloadsFlowThroughActualHandlersToDraftExport() throws Exception {
        String origin=System.getenv("SENTINEL_C1_SYNTHETIC_SOURCE_FIXTURE");
        CollectionRunSpec bound=spec(); JsonNode scopeNode=null;
        List<byte[]> events=new ArrayList<>();
        if(origin!=null) {
            Path input=Path.of(origin);scopeNode=MAPPER.readTree(Files.readAllBytes(input.resolve("scope.json")));
            Map<String,CollectionRunSpec.KeyEpoch> epochs=new HashMap<>();
            for(String purpose:CollectionRunSpec.PURPOSES) {
                JsonNode epoch=scopeNode.path("epochs").path(purpose.toUpperCase(java.util.Locale.ROOT));
                epochs.put(purpose,new CollectionRunSpec.KeyEpoch(epoch.path("key_version").asText(),epoch.path("key_epoch").asText()));
            }
            bound=new CollectionRunSpec(UUID.fromString(scopeNode.path("run_id").asText()),scopeNode.path("schema_bundle_sha256").asText(),
                    "c1-offline-test",Instant.parse(scopeNode.path("start").asText()),CollectionRunSpec.REQUIRED_TOPICS,epochs);
            for(JsonNode raw:MAPPER.readTree(Files.readAllBytes(input.resolve("source-events.json")))) events.add(raw.asText().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } else {
            var node=fixtureNode("auth.valid.json");node.withObject("/correlation").put("tenant_id","11111111-1111-4111-8111-111111111111");
            events.add(CanonicalJson.bytes(node));
        }
        Map<CollectorDeliveryLedger.Partition,Integer> counts=new HashMap<>();
        for(byte[] event:events){String source=MAPPER.readTree(event).path("telemetry_source").asText();
            String topic="sentinel.telemetry.v2."+source.toLowerCase(java.util.Locale.ROOT).replace('_','-');
            counts.merge(new CollectorDeliveryLedger.Partition(topic,0),1,Integer::sum);}
        Map<CollectorDeliveryLedger.Partition,CollectorDeliveryLedger.Interval> intervals=new HashMap<>();
        counts.forEach((key,count)->intervals.put(key,new CollectorDeliveryLedger.Interval(10,10+count)));
        String tenant=scopeNode==null?"11111111-1111-4111-8111-111111111111":scopeNode.path("tenant_id").asText();
        var scope=new CollectorDeliveryLedger.Scope(bound.runId(),UUID.fromString(tenant),bound.schemaBundleSha256(),
                scopeNode==null?"c".repeat(64):CanonicalJson.sha256(scopeNode),intervals);
        Path workspace=temp.resolve("source-workspace");ResearchCollectorRoot.provisionOffline(workspace,MAPPER);
        var owned=ResearchCollectorRoot.claimOffline(workspace,bound,scope,scopeNode==null?"d".repeat(64):scopeNode.path("fixture_sha256").asText());
        var factory=new ConcurrentKafkaListenerContainerFactory<String,byte[]>();
        @SuppressWarnings("unchecked")
        var consumerFactory=(org.springframework.kafka.core.ConsumerFactory<String,byte[]>)mock(org.springframework.kafka.core.ConsumerFactory.class);
        when(consumerFactory.isAutoCommit()).thenReturn(false);
        when(consumerFactory.getConfigurationProperties()).thenReturn(Map.of("enable.auto.commit",false));
        factory.setConsumerFactory(consumerFactory);
        Path output=Path.of("build/c1-offline-fixtures").resolve(UUID.randomUUID().toString()).toAbsolutePath();Files.createDirectories(output.getParent());
        try(var collector=DedicatedResearchCollector.openOffline(owned,bound,MAPPER,
                Clock.fixed(scopeNode==null?INGEST:bound.startedAt().plusSeconds(10),ZoneOffset.UTC),factory)) {
            Map<String,Long> offsets=new HashMap<>();
            for(byte[] bytes:events) {
                String topic="sentinel.telemetry.v2."+MAPPER.readTree(bytes).path("telemetry_source").asText().toLowerCase(java.util.Locale.ROOT).replace('_','-');
                long offset=offsets.getOrDefault(topic,10L);offsets.put(topic,offset+1);
                var record=new ConsumerRecord<String,byte[]>(topic,0,offset,"synthetic",bytes);
                record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,bound.runId().toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                var ack=mock(Acknowledgment.class);collector.receiveOffline(record,ack);verify(ack).acknowledge();
            }
            collector.sealDraft(output);
            assertThat(Files.isRegularFile(output.resolve("DRAFT-SHA256SUMS.txt"))).isTrue();
            assertThatThrownBy(()->collector.sealDraft(output.resolveSibling("another"))).hasMessage("C1_TERMINAL_NO_REPLAY");
            assertThat(Files.readString(output.resolve("research-b2/000001.json"))).contains("ENROLLED");
            System.out.println("C1_OFFLINE_FIXTURE="+output);
        }
    }
}
