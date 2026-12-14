package io.sentinelx.collector.telemetry;

import static io.sentinelx.collector.telemetry.TelemetryTestSupport.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerGroupMetadata;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.core.ConsumerFactory;

/** Real native/source/ledger/export paths with an offline recording Kafka interface only. */
class C2CollectorIntegrationTests {
    @TempDir Path temp;

    @Test
    void originalSourceBytesReachControlledCommitAndSealedOriginalHistories() throws Exception {
        sourceFlow(false);
    }
    @Test
    void staleGenerationRetainsOriginalHistoriesWithoutSuccessfulExport() throws Exception {
        sourceFlow(true);
    }
    @SuppressWarnings("unchecked")
    void sourceFlow(boolean stale) throws Exception {
        String input=System.getenv("SENTINEL_C1_SYNTHETIC_SOURCE_FIXTURE");
        var events=new ArrayList<byte[]>();
        CollectionRunSpec bound=spec();
        var scopeNode=input==null?null:MAPPER.readTree(Files.readAllBytes(Path.of(input).resolve("scope.json")));
        if(scopeNode!=null) {
            Map<String,CollectionRunSpec.KeyEpoch> epochs=new HashMap<>();
            for(String purpose:CollectionRunSpec.PURPOSES) {
                var epoch=scopeNode.path("epochs").path(purpose.toUpperCase(java.util.Locale.ROOT));
                epochs.put(purpose,new CollectionRunSpec.KeyEpoch(epoch.path("key_version").asText(),epoch.path("key_epoch").asText()));
            }
            bound=new CollectionRunSpec(UUID.fromString(scopeNode.path("run_id").asText()),scopeNode.path("schema_bundle_sha256").asText(),
                    "c2-offline-test",Instant.parse(scopeNode.path("start").asText()),CollectionRunSpec.REQUIRED_TOPICS,epochs);
            for(var raw:MAPPER.readTree(Files.readAllBytes(Path.of(input).resolve("source-events.json"))))
                events.add(raw.asText().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } else {
            var node=fixtureNode("auth.valid.json");
            node.withObject("/correlation").put("tenant_id","11111111-1111-4111-8111-111111111111");
            events.add(CanonicalJson.bytes(node));
        }
        Map<TopicPartition,List<ConsumerRecord<String,byte[]>>> records=new HashMap<>();
        for(byte[] bytes:events) {
            String topic="sentinel.telemetry.v2."+MAPPER.readTree(bytes).path("telemetry_source").asText().toLowerCase(java.util.Locale.ROOT).replace('_','-');
            var partition=new TopicPartition(topic,0);
            var list=records.computeIfAbsent(partition,ignored->new ArrayList<>());
            var record=new ConsumerRecord<String,byte[]>(topic,0,10+list.size(),"synthetic",bytes);
            record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,bound.runId().toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            list.add(record);
        }
        Map<CollectorDeliveryLedger.Partition,CollectorDeliveryLedger.Interval> intervals=new HashMap<>();
        records.forEach((key,value)->intervals.put(new CollectorDeliveryLedger.Partition(key.topic(),key.partition()),new CollectorDeliveryLedger.Interval(10,10+value.size())));
        var scope=new CollectorDeliveryLedger.Scope(bound.runId(),UUID.fromString(scopeNode==null?"11111111-1111-4111-8111-111111111111":scopeNode.path("tenant_id").asText()),
                bound.schemaBundleSha256(),scopeNode==null?"c".repeat(64):CanonicalJson.sha256(scopeNode),intervals);
        Path workspace=temp.resolve("workspace");ResearchCollectorRoot.provisionOffline(workspace,MAPPER);
        var owned=ResearchCollectorRoot.claimOffline(workspace,bound,scope,scopeNode==null?"d".repeat(64):scopeNode.path("fixture_sha256").asText());
        Consumer<String,byte[]> raw=mock(Consumer.class);
        when(raw.assignment()).thenReturn(java.util.Set.copyOf(records.keySet()));
        when(raw.groupMetadata()).thenReturn(new ConsumerGroupMetadata("synthetic-group",7,"synthetic-member",Optional.empty()));
        when(raw.poll(any(Duration.class))).thenReturn(new ConsumerRecords<>(records));
        ConsumerFactory<String,byte[]> original=mock(ConsumerFactory.class);
        when(original.isAutoCommit()).thenReturn(false);
        when(original.getConfigurationProperties()).thenReturn(Map.of("enable.auto.commit",false));
        when(original.createConsumer(any(),any(),any(),any())).thenReturn(raw);
        var factory=new ConcurrentKafkaListenerContainerFactory<String,byte[]>();factory.setConsumerFactory(original);
        Path output=Path.of("build/c2-offline-fixtures").resolve(UUID.randomUUID().toString()).toAbsolutePath();Files.createDirectories(output.getParent());
        try(var collector=DedicatedResearchCollector.openFencedOffline(owned,bound,MAPPER,
                Clock.fixed(scopeNode==null?INGEST:bound.startedAt().plusSeconds(10),ZoneOffset.UTC),factory)) {
            Consumer<String,byte[]> wrapped=(Consumer<String,byte[]>)(Consumer<?,?>)factory.getConsumerFactory()
                    .createConsumer("synthetic-group","synthetic-client","-0",new java.util.Properties());
            var observed=wrapped.poll(Duration.ofMillis(1));
            if(stale) {
                when(raw.groupMetadata()).thenReturn(new ConsumerGroupMetadata("synthetic-group",8,"synthetic-member",Optional.empty()));
                var first=observed.iterator().next();var part=new TopicPartition(first.topic(),first.partition());
                assertThatThrownBy(()->collector.receiveOffline(first,()->wrapped.commitSync(Map.of(part,new OffsetAndMetadata(first.offset()+1)),Duration.ofSeconds(1))))
                        .hasMessage("C2_COMMIT_FAILED");
                verify(raw,never()).commitSync(anyMap(),any(Duration.class));
                assertThatThrownBy(()->collector.sealDraft(output)).hasMessage("C1_TERMINAL_NO_REPLAY");
                assertThat(Files.exists(output)).isFalse();
                CollectionRunSpec failedSpec=bound;
                String failedFixture=scopeNode==null?"d".repeat(64):scopeNode.path("fixture_sha256").asText();
                assertThatThrownBy(()->ResearchCollectorRoot.claimOffline(workspace,failedSpec,scope,failedFixture))
                        .isInstanceOf(java.nio.file.FileAlreadyExistsException.class);
                Path retained=output.resolveSibling(output.getFileName()+"-failed-originals");Files.createDirectory(retained);
                for(String folder:List.of("b2-original","c2-original","runs")) {
                    Path sourceRoot=owned.path().resolve(folder);
                    try(var paths=Files.walk(sourceRoot)) {
                        for(Path path:paths.filter(Files::isRegularFile).toList()) {
                            Path target=retained.resolve(folder).resolve(sourceRoot.relativize(path));
                            Files.createDirectories(target.getParent());ResearchCollectorRoot.writeNew(target,Files.readAllBytes(path));
                        }
                    }
                }
                assertThat(Files.readString(retained.resolve("c2-original/000002.json"))).contains("REJECTED","C2_GENERATION_CHANGED");
                assertThat(Files.exists(retained.resolve("DRAFT-SHA256SUMS.txt"))).isFalse();
                System.out.println("C2_NEGATIVE_FIXTURE="+retained);
                return;
            }
            for(var partition:observed.partitions().stream().sorted(java.util.Comparator.comparing(TopicPartition::topic)).toList()) {
                for(var record:observed.records(partition)) {
                    collector.receiveOffline(record,()->wrapped.commitSync(Map.of(partition,new OffsetAndMetadata(record.offset()+1)),Duration.ofSeconds(1)));
                }
            }
            verify(raw,times(events.size())).commitSync(anyMap(),eq(Duration.ofSeconds(1)));
            collector.sealDraft(output);
            assertThat(Files.isRegularFile(output.resolve("research-c2/000001.json"))).isTrue();
            assertThat(Files.readString(output.resolve("research-c2/000001.json"))).contains("GENERATION");
            assertThat(Files.readString(output.resolve("research-b2/000001.json"))).contains("ENROLLED");
            assertThat(Files.isRegularFile(output.resolve("DRAFT-SHA256SUMS.txt"))).isTrue();
            System.out.println("C2_OFFLINE_FIXTURE="+output);
        }
    }
}
