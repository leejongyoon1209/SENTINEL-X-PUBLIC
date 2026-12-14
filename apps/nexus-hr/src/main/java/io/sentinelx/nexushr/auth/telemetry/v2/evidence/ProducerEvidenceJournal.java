package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Map;
import tools.jackson.databind.ObjectMapper;

/** Restricted sidecar, NOT canonical telemetry. Fresh roots only; no retry/repair on failure. */
public final class ProducerEvidenceJournal {
    private final Path root;
    private final ObjectMapper mapper = new ObjectMapper();
    private final int limit;
    private int sequence;
    private boolean unavailable;
    private NativeRecordSink offlineSink;
    private io.sentinelx.research.localasof.LocalEvidenceJournal local;
    private java.time.Clock localClock;

    /** Explicit attachment before first native append; never selected by configuration. */
    public synchronized void observeLocal(io.sentinelx.research.localasof.LocalEvidenceJournal observer,
            java.time.Clock clock) {
        if (sequence != 0 || offlineSink != null || local != null || !observer.binding().role().equals("PRODUCER"))
            throw new IllegalStateException("LOCAL_PRODUCER_ATTACHMENT");
        local=observer;localClock=java.util.Objects.requireNonNull(clock);
    }
    synchronized io.sentinelx.research.localasof.LocalEvidenceJournal local() { return local; }

    /** Explicit OFFLINE v2 boundary; no configuration/default runtime activation. */
    @FunctionalInterface public interface NativeRecordSink {
        void append(byte[] originalRecord) throws IOException;
    }

    private ProducerEvidenceJournal(NativeRecordSink sink, int limit) {
        if (sink == null || limit < 1 || limit > 262144)
            throw new IllegalArgumentException("B1_V2_JOURNAL_CONFIGURATION");
        this.root = null;
        this.limit = limit;
        this.offlineSink = sink;
    }

    public static ProducerEvidenceJournal offlineVersioned(NativeRecordSink sink, int limit) {
        return new ProducerEvidenceJournal(sink, limit);
    }

    public ProducerEvidenceJournal(Path root, int limit) throws IOException {
        String raw = root.toString();
        if (!root.isAbsolute() || raw.startsWith("\\\\") || raw.startsWith("//")
                || !root.normalize().equals(root) || limit < 1 || limit > 4096) {
            throw new IllegalArgumentException("B1_JOURNAL_CONFIGURATION");
        }
        for (Path part = root.getParent(); part != null; part = part.getParent()) {
            if (Files.isSymbolicLink(part) || !Files.isDirectory(part, LinkOption.NOFOLLOW_LINKS)
                    || Files.readAttributes(part, java.nio.file.attribute.BasicFileAttributes.class,
                            LinkOption.NOFOLLOW_LINKS).isOther()) {
                throw new IOException("B1_UNSAFE_PARENT");
            }
        }
        Files.createDirectory(root);
        this.root = root;
        this.limit = limit;
    }

    /** One forced file per transition avoids shared append/truncated-tail reuse. */
    synchronized boolean append(Map<String, Object> record) {
        if (unavailable) return false;
        if (sequence >= limit) {
            unavailable = true;
            return false;
        }
        try {
            Map<String, Object> numbered = new java.util.HashMap<>(record);
            numbered.put("sequence", sequence + 1);
            numbered.put("record_ref", "b1-record-" + (sequence + 1));
            if (offlineSink != null) {
                Object version = numbered.get("schema_version");
                if ("f1-b1-producer-journal-v1".equals(version))
                    numbered.put("schema_version", "f1-b1-producer-journal-v2");
                else if ("f1-b1-source-observation-v1".equals(version))
                    numbered.put("schema_version", "f1-b1-source-observation-v2");
                else throw new IOException("B1_V2_NATIVE_VERSION");
            }
            byte[] bytes = (mapper.writeValueAsString(numbered) + "\n")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (bytes.length > 8192) throw new IOException("B1_RECORD_LIMIT");
            if (offlineSink != null) {
                offlineSink.append(bytes);
                sequence++;
                return true;
            }
            Path target = root.resolve(String.format(java.util.Locale.ROOT, "%06d.json", ++sequence));
            try (FileChannel file = FileChannel.open(target, StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) file.write(buffer);
                file.force(true);
            }
            if(local!=null)local.nativeDurable(bytes,localClock.instant());
            return true;
        } catch (IOException | RuntimeException failure) {
            unavailable = true;
            return false;
        }
    }

    public synchronized boolean available() { return !unavailable; }
    public synchronized int recordCount() { return sequence; }
}
