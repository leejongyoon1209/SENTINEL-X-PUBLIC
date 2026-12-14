package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import java.nio.file.*;
import java.util.*;
import tools.jackson.databind.ObjectMapper;

/** Synthetic byte-sink fixture only: no Source, database, Kafka or authority. */
public final class ProducerNativeFixture {
    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]); Files.createDirectory(root);
        ObjectMapper mapper = new ObjectMapper();
        Map<String,Object> template = mapper.readValue(Files.readString(Path.of(args[1])), Map.class);
        var rows = new ArrayList<byte[]>();
        var journal = ProducerEvidenceJournal.offlineVersioned(rows::add, 4097);
        for (int i=0; i<4097; i++) {
            Map<String,Object> row = new HashMap<>(template);
            row.put("operation_ref", "operation-" + i);
            row.put("opportunity_ref", "opportunity-" + i);
            if (!journal.append(row)) throw new IllegalStateException("V2_APPEND_REJECTED");
        }
        var last = mapper.readTree(rows.getLast());
        if (last.path("sequence").asInt()!=4097 ||
                !last.path("schema_version").asText().equals("f1-b1-producer-journal-v2"))
            throw new IllegalStateException("V2_NATIVE_SEQUENCE_OR_VERSION");
        if (journal.append(template) || journal.available()) throw new IllegalStateException("V2_LIMIT");
        try (var channel = java.nio.channels.FileChannel.open(root.resolve("producer.jsonl"),
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            for (byte[] row: rows) {
                var buffer = java.nio.ByteBuffer.wrap(row);
                while(buffer.hasRemaining()) channel.write(buffer);
            }
            channel.force(true);
        }
        var legacy = new ProducerEvidenceJournal(root.resolve("legacy"),4096);
        var sequence = ProducerEvidenceJournal.class.getDeclaredField("sequence");
        sequence.setAccessible(true); sequence.setInt(legacy,4095);
        if (!legacy.append(template) || legacy.append(template) || legacy.available())
            throw new IllegalStateException("LEGACY_LIMIT_CHANGED");
        var legacyRow = mapper.readTree(Files.readString(root.resolve("legacy/004096.json")));
        if (!legacyRow.path("schema_version").asText().equals("f1-b1-producer-journal-v1"))
            throw new IllegalStateException("LEGACY_VERSION_CHANGED");
        var failed = ProducerEvidenceJournal.offlineVersioned(raw -> {
            throw new java.io.IOException("SYNTHETIC_IO_FAILURE");
        },2);
        if (failed.append(template) || failed.append(template) || failed.available())
            throw new IllegalStateException("SINK_FAILURE_NOT_LATCHED");
        Files.writeString(root.resolve("result.json"),
            "{\"role\":\"PRODUCER\",\"rows\":4097,\"cases\":3,\"status\":\"PASS\",\"synthetic_only\":true}",
            StandardOpenOption.CREATE_NEW);
        System.out.println("PRODUCER_NATIVE_FIXTURE_PASS");
    }
}
