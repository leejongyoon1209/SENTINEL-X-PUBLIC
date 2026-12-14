package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.*;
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
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.MockConsumer;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

/** Existing B1/D1 original wire fixtures, real client test interface and native store. */
class FiniteCaptureInstalledFlowTests {
    @Test void sourceOriginalsCaptureWithoutAnyAckOrCommit() throws Exception {
        var mapper=new ObjectMapper();
        var source=Path.of(System.getenv("SENTINEL_C1_SYNTHETIC_SOURCE_FIXTURE"));
        var scope=mapper.readTree(Files.readAllBytes(source.resolve("scope.json")));
        var root=Path.of("build/finite-capture-fixtures").toAbsolutePath().resolve(UUID.randomUUID().toString());
        Files.createDirectories(root);
        var events=new HashMap<TopicPartition,List<ConsumerRecord<byte[],byte[]>>>();
        String run=scope.path("run_id").asText();
        for(var wire:mapper.readTree(Files.readAllBytes(source.resolve("source-events.json")))) {
            byte[] bytes=wire.asText().getBytes(java.nio.charset.StandardCharsets.UTF_8);
            String topic=mapper.readTree(bytes).path("telemetry_source").asText().toLowerCase(java.util.Locale.ROOT).replace('_','-');
            var tp=new TopicPartition("sentinel.telemetry.v2."+topic,0);
            var rows=events.computeIfAbsent(tp,ignored->new ArrayList<>());
            // Actual AUTH/HTTP producer key: trusted request ID, else original AUTH event UUID.
            var event=mapper.readTree(bytes);String requestId=event.path("correlation").path("request_id").asText();
            String key=requestId.isEmpty()?event.path("event_id").asText():requestId;
            var r=new ConsumerRecord<byte[],byte[]>(tp.topic(),0,rows.size(),key.getBytes(java.nio.charset.StandardCharsets.UTF_8),bytes);
            r.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,run.getBytes(java.nio.charset.StandardCharsets.US_ASCII));rows.add(r);
        }
        var ranges=events.entrySet().stream().sorted(java.util.Comparator.comparing(e->e.getKey().topic()))
                .map(e->new FiniteCaptureScope.Range(e.getKey().topic(),0,"AAAAAAAAAAAAAAAAAAAAAA",0,e.getValue().size())).toList();
        var epochs=new HashMap<String,CollectionRunSpec.KeyEpoch>();
        for(String purpose:CollectionRunSpec.PURPOSES) {
            var e=scope.path("epochs").path(purpose.toUpperCase(java.util.Locale.ROOT));
            epochs.put(purpose,new CollectionRunSpec.KeyEpoch(e.path("key_version").asText(),e.path("key_epoch").asText()));
        }
        var start=Instant.parse(scope.path("start").asText());
        var plan=new FiniteCaptureScope(FiniteCaptureScope.VERSION,"SYNTHETIC",run,scope.path("tenant_id").asText(),
                scope.path("fixture_sha256").asText(),scope.path("schema_bundle_sha256").asText(),"finite-capture-installed",
                "synthetic.invalid:9093","synthetic-cluster",ranges,epochs,root.resolve("workspace").toString(),
                start.toString(),start.plusSeconds(60).toString(),10000,32,1024*1024,65536,10,100);
        var raw=spy(new MockConsumer<byte[],byte[]>(OffsetResetStrategy.NONE));
        var beginnings=new HashMap<TopicPartition,Long>();var ends=new HashMap<TopicPartition,Long>();
        events.forEach((tp,rows)->{beginnings.put(tp,0L);ends.put(tp,(long)rows.size());});
        raw.updateBeginningOffsets(beginnings);raw.updateEndOffsets(ends);
        raw.schedulePollTask(()->events.values().forEach(rows->rows.forEach(raw::addRecord)));
        var authority=new CaptureAuthority() {
            public Map<String,Object> authorize(FiniteCaptureScope s) {return Map.of("bootstrap.servers",s.bootstrapServers(),"security.protocol","SSL");}
            public void revalidate(FiniteCaptureScope s,Instant at) {}
        };
        var result=new FiniteCaptureDriver(Clock.fixed(start.plusSeconds(10),ZoneOffset.UTC),System::nanoTime,s->{})
                .capture(plan,authority,(s,p,budget)->KafkaCaptureInput.wrap(raw,Duration.ofMillis(100)),new AtomicBoolean());
        assertThat(result.received()).isEqualTo(events.values().stream().mapToInt(List::size).sum());
        assertThat(result.root().resolve("capture-export/native/SHA256SUMS.txt")).exists();
        assertThat(mockingDetails(raw).getInvocations().stream().map(i->i.getMethod().getName()))
                .doesNotContain("commitSync","commitAsync","subscribe","committed","groupMetadata");
        assertThat(raw.closed()).isTrue();
        System.out.println("FINITE_CAPTURE_FIXTURE="+result.root());
    }
}
