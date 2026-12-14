package io.sentinelx.collector.telemetry;

import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import tools.jackson.databind.ObjectMapper;

/** Synthetic ConsumerRecord objects only; no broker/client loop or commit. */
public final class CollectorNativeFixture {
    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        Path root=Path.of(args[0]); Files.createDirectory(root);
        ObjectMapper mapper=new ObjectMapper();
        var input=mapper.readTree(Files.readString(Path.of(args[1])));
        UUID run=UUID.fromString(input.path("collection_run_id").asText());
        UUID tenant=UUID.fromString("22222222-2222-4222-8222-222222222222");
        String topic=input.path("topic").asText();
        var partition=new CollectorDeliveryLedger.Partition(topic,0);
        var scope=new CollectorDeliveryLedger.Scope(run,tenant,
                input.path("schema_bundle_sha256").asText(),input.path("scope_sha256").asText(),
                Map.of(partition,new CollectorDeliveryLedger.Interval(0,10000)));
        Clock clock=Clock.fixed(Instant.parse(input.path("at").asText()),ZoneOffset.UTC);
        var rows=new ArrayList<byte[]>();
        var ledger=CollectorDeliveryLedger.offlineVersioned(scope,clock,4097,10000,rows::add);
        for(int i=0;i<4096;i++) {
            byte[] payload=mapper.writeValueAsBytes(Map.of("telemetry_source","AUTH",
                    "event_id",String.format("33333333-3333-4333-8333-%012d",i),
                    "correlation",Map.of("tenant_id",tenant.toString())));
            ledger.observe(new ConsumerRecord<>(topic,0,i,"synthetic",payload),run);
        }
        var last=mapper.readTree(rows.getLast());
        if(last.path("sequence").asInt()!=4097 ||
                !last.path("schema_version").asText().equals("f1-b2-delivery-ledger-v2"))
            throw new IllegalStateException("V2_NATIVE_SEQUENCE_OR_VERSION");
        boolean overflow=false;
        try { ledger.observe(new ConsumerRecord<>(topic,0,4096,"synthetic",new byte[0]),run); }
        catch(CollectionIntegrityException expected) { overflow=true; }
        if(!overflow || ledger.available()) throw new IllegalStateException("V2_LIMIT");
        try(var channel=java.nio.channels.FileChannel.open(root.resolve("collector.jsonl"),
                StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)) {
            for(byte[] row:rows) {
                var buffer=java.nio.ByteBuffer.wrap(row);
                while(buffer.hasRemaining()) channel.write(buffer);
            }
            channel.force(true);
        }
        var legacy=new CollectorDeliveryLedger(scope,root.resolve("legacy"),clock,4096);
        var sequence=CollectorDeliveryLedger.class.getDeclaredField("sequence");
        sequence.setAccessible(true); sequence.setInt(legacy,4095);
        legacy.observe(new ConsumerRecord<>(topic,0,0,"synthetic",new byte[0]),run);
        boolean oldOverflow=false;
        try { legacy.observe(new ConsumerRecord<>(topic,0,1,"synthetic",new byte[0]),run); }
        catch(CollectionIntegrityException expected) { oldOverflow=true; }
        if(!oldOverflow || !mapper.readTree(Files.readString(root.resolve("legacy/004096.json")))
                .path("schema_version").asText().equals(CollectorDeliveryLedger.VERSION))
            throw new IllegalStateException("LEGACY_LIMIT_CHANGED");
        boolean failed=false;
        try { CollectorDeliveryLedger.offlineVersioned(scope,clock,2,2,raw -> {
            throw new java.io.IOException("SYNTHETIC_IO_FAILURE");
        }); } catch(CollectionIntegrityException expected) { failed=true; }
        if(!failed) throw new IllegalStateException("SINK_FAILURE_NOT_LATCHED");
        Files.writeString(root.resolve("result.json"),
            "{\"role\":\"COLLECTOR\",\"rows\":4097,\"cases\":3,\"status\":\"PASS\",\"synthetic_only\":true}",
            StandardOpenOption.CREATE_NEW);
        System.out.println("COLLECTOR_NATIVE_FIXTURE_PASS");
    }
}
