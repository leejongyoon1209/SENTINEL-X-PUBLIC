package io.sentinelx.collector.telemetry;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.format.DateTimeFormatterBuilder;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

/** Disabled default. Explicit local harness construction is NOT operational authority. */
@Component
public final class CollectorDeliveryLedger {
    public static final String VERSION = "f1-b2-delivery-ledger-v1";
    private final ObjectMapper mapper = new ObjectMapper();
    private final Scope scope;
    private final Path root;
    private final Clock clock;
    private final int limit;
    private final String ledgerId = UUID.randomUUID().toString();
    private int sequence;
    private int deliveries;
    private int deliveryLimit = 1024;
    private PerPollB2 perPoll;
    private Runnable rowBudget = () -> {};
    /** Explicit local composition only; no default Spring activation or C2 authority. */
    public static CollectorDeliveryLedger perPoll(PerPollB2 owner) {
        var router = new CollectorDeliveryLedger();
        router.perPoll = java.util.Objects.requireNonNull(owner);
        return router;
    }
    CollectorDeliveryLedger(Scope scope, Path root, Clock clock, Runnable rowBudget) throws IOException {
        this(scope, root, clock, 4096, rowBudget);
    }
    private NativeRecordSink offlineSink;
    private io.sentinelx.research.localasof.LocalEvidenceJournal local;
    /** Attach before delivery; initial ENROLLED bytes are retained with a conservative current time. */
    public synchronized void observeLocal(io.sentinelx.research.localasof.LocalEvidenceJournal observer) throws IOException {
        if(scope==null||offlineSink!=null||local!=null||deliveries!=0||sequence!=1
                ||!observer.binding().role().equals("COLLECTOR")
                ||!observer.binding().runId().equals(scope.runId().toString())
                ||!observer.binding().tenant().equals(scope.tenantId().toString())
                ||!observer.binding().scope().equals(scope.scopeSha256()))throw new IllegalStateException("LOCAL_COLLECTOR_ATTACHMENT");
        observer.nativeDurable(Files.readAllBytes(root.resolve("000001.json")),clock.instant());local=observer;
    }
    private boolean unavailable;
    private boolean strict;
    private boolean frozen;
    private int ackReturned;
    private boolean unknown;
    private boolean commitFenced;
    private String commitGeneration;
    private Thread consumerThread;
    private Delivery activeCommit;
    private int boundaryCrossings;
    private final Map<String, String> originalHashes = new TreeMap<>();
    private final Map<Partition, Long> acknowledged = new HashMap<>();
    private final Map<Partition, TreeMap<Long, Boolean>> durable = new HashMap<>();
    private final Map<String, Integer> repeats = new HashMap<>();
    private final Map<String, Integer> pending = new HashMap<>();
    private final java.util.Set<Partition> revoked = new java.util.HashSet<>();

    public CollectorDeliveryLedger() { scope = null; root = null; clock = Clock.systemUTC(); limit = 0; }
    /** Explicit OFFLINE v2 boundary; never selected by Spring/configuration. */
    @FunctionalInterface public interface NativeRecordSink {
        void append(byte[] originalRecord) throws IOException;
    }

    private CollectorDeliveryLedger(Scope scope, Clock clock, int limit, int deliveryLimit,
            NativeRecordSink sink) {
        if (limit < 1 || limit > 262144 || deliveryLimit < 1 || deliveryLimit > 65536 || sink == null)
            throw new IllegalArgumentException("B2_V2_JOURNAL_CONFIGURATION");
        this.scope = java.util.Objects.requireNonNull(scope);
        this.clock = java.util.Objects.requireNonNull(clock);
        this.root = null;
        this.limit = limit;
        this.deliveryLimit = deliveryLimit;
        this.offlineSink = sink;
        enroll();
    }

    public static CollectorDeliveryLedger offlineVersioned(Scope scope, Clock clock,
            int limit, int deliveryLimit, NativeRecordSink sink) {
        return new CollectorDeliveryLedger(scope, clock, limit, deliveryLimit, sink);
    }
    public record Partition(String topic, int partition) {
        public Partition {
            if (!CollectionRunSpec.REQUIRED_TOPICS.contains(topic) || partition < 0)
                throw new IllegalArgumentException("B2_PARTITION_INVALID");
        }
    }
    public record Interval(long start, long endExclusive) {
        public Interval { if (start < 0 || endExclusive < start) throw new IllegalArgumentException("B2_INTERVAL_INVALID"); }
    }
    public record Scope(UUID runId, UUID tenantId, String schemaSha256, String scopeSha256,
            Map<Partition, Interval> intervals) {
        public Scope {
            java.util.Objects.requireNonNull(runId); java.util.Objects.requireNonNull(tenantId);
            if (schemaSha256 == null || !schemaSha256.matches("[0-9a-f]{64}")
                    || scopeSha256 == null || !scopeSha256.matches("[0-9a-f]{64}")
                    || intervals.isEmpty() || intervals.size() > 64) throw new IllegalArgumentException("B2_SCOPE_INVALID");
            intervals = Map.copyOf(intervals);
        }
        @Override public String toString() { return "Scope[RESTRICTED]"; }
    }

    public CollectorDeliveryLedger(Scope scope, Path root, Clock clock, int limit) throws IOException {
        this(scope, root, clock, limit, () -> {});
    }
    private CollectorDeliveryLedger(Scope scope, Path root, Clock clock, int limit, Runnable rowBudget) throws IOException {
        if (!root.isAbsolute() || root.toString().startsWith("\\\\") || root.toString().startsWith("//")
                || !root.normalize().equals(root) || limit < 1 || limit > 4096)
            throw new IllegalArgumentException("B2_JOURNAL_CONFIGURATION");
        for (Path p = root.getParent(); p != null; p = p.getParent()) {
            if (Files.isSymbolicLink(p) || !Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)
                    || Files.readAttributes(p, java.nio.file.attribute.BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).isOther())
                throw new IOException("B2_UNSAFE_PARENT");
        }
        Files.createDirectory(root);
        this.scope = java.util.Objects.requireNonNull(scope); this.root = root;
        this.clock = java.util.Objects.requireNonNull(clock); this.limit = limit;
        this.rowBudget = java.util.Objects.requireNonNull(rowBudget);
        enroll();
    }

    private void enroll() {
        var intervals = scope.intervals().entrySet().stream().sorted(java.util.Comparator
                .comparing((Map.Entry<Partition, Interval> entry) -> entry.getKey().topic())
                .thenComparingInt(entry -> entry.getKey().partition())).map(entry -> Map.<String,Object>of(
                        "topic", entry.getKey().topic(), "partition", entry.getKey().partition(),
                        "start", entry.getValue().start(), "end_exclusive", entry.getValue().endExclusive())).toList();
        append(Map.of("phase", "ENROLLED", "intervals", intervals));
    }

    public synchronized Delivery observe(ConsumerRecord<String, byte[]> record, UUID configuredRun) {
        if (perPoll != null) return perPoll.observe(record, configuredRun);
        if (scope == null) return null;
        requireWritable();
        if (!scope.runId().equals(configuredRun)) throw new CollectionIntegrityException("B2_RUN_BINDING");
        Partition partition = new Partition(record.topic(), record.partition());
        Interval interval = scope.intervals().get(partition);
        if (interval == null) {
            if (strict) throw new CollectionIntegrityException("C1_PARTITION_NOT_SELECTED");
            return null;
        }
        if (record.offset() < interval.start() || record.offset() >= interval.endExclusive())
            throw new CollectionIntegrityException("B2_OFFSET_OUT_OF_SCOPE");
        if (revoked.contains(partition)) throw new CollectionIntegrityException("B2_PARTITION_REVOKED");
        if (deliveries >= deliveryLimit || (record.value() != null && record.value().length > 1024 * 1024))
            throw new CollectionIntegrityException("B2_BACKPRESSURE");
        var states = durable.computeIfAbsent(partition, ignored -> new TreeMap<>());
        states.put(record.offset(), false);
        String key = record.topic() + ":" + record.partition() + ":" + record.offset();
        pending.merge(key, 1, Integer::sum);
        int attempt = repeats.merge(key, 1, Integer::sum);
        Delivery delivery = new Delivery(partition, record.offset(), ++deliveries, attempt);
        delivery.rawHash = record.value() == null ? null : CanonicalJson.sha256(record.value());
        var header = record.headers().lastHeader(KafkaAuthTelemetryListener.RUN_ID_HEADER);
        if (header != null && KafkaAuthTelemetryListener.validRunHeader(header))
            delivery.headerRun = UUID.fromString(new String(header.value(), java.nio.charset.StandardCharsets.US_ASCII)).toString();
        try {
            var node = mapper.readTree(record.value());
            String id = node.path("event_id").asText();
            if (id.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) delivery.eventId = id;
            String source = node.path("telemetry_source").asText();
            try { delivery.source = TelemetrySource.valueOf(source).name(); } catch (IllegalArgumentException ignored) { delivery.source = null; }
            String tenant = node.path("correlation").path("tenant_id").asText();
            if (tenant.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
                delivery.foreignTenant = !tenant.equals(scope.tenantId().toString());
                delivery.tenantApplicability = delivery.foreignTenant ? "FOREIGN" : "CLAIMED_MATCH";
            }
        } catch (RuntimeException ignored) { /* No invented identity for invalid input. */ }
        delivery.write("DELIVERY", Map.of("delivery_sequence", attempt, "tenant_applicability", delivery.tenantApplicability));
        return delivery;
    }

    public synchronized void revoke(Partition partition) {
        if (perPoll != null) { perPoll.interrupted("REVOKED"); return; }
        if (scope == null || !scope.intervals().containsKey(partition)) return;
        requireWritable();
        revoked.add(partition);
        append(Map.of("phase", "REVOKED", "topic", partition.topic(), "partition", partition.partition()));
    }

    public synchronized boolean available() { return !unavailable && (perPoll == null || perPoll.available()); }

    public boolean dedicated() { return scope != null; }

    synchronized Scope commitScope() { requireDedicatedScope(); return scope; }
    synchronized void enableCommitFence() {
        requireDedicatedScope();
        if (commitFenced || deliveries != 0) throw new CollectionIntegrityException("C2_FENCE_BINDING");
        commitFenced = true;
    }
    /** Snapshot comes from the controlled poll, never regenerated at ACK time. */
    synchronized void pinCommitGeneration(String generation) {
        requireWritable();
        if (!commitFenced || generation == null || !generation.matches("[0-9a-f]{64}"))
            throw new CollectionIntegrityException("C2_GENERATION_INVALID");
        if (consumerThread != null && consumerThread != Thread.currentThread())
            throw new CollectionIntegrityException("C2_CONSUMER_THREAD");
        if (commitGeneration != null && !commitGeneration.equals(generation))
            throw new CollectionIntegrityException("C2_GENERATION_CHANGED");
        consumerThread = Thread.currentThread(); commitGeneration = generation;
    }
    /** Last local admission point; only the original exact ACK candidate is allowed. */
    synchronized void requireActiveCommit(java.util.Map<org.apache.kafka.common.TopicPartition,
            org.apache.kafka.clients.consumer.OffsetAndMetadata> offsets) {
        requireWritable();
        if (!commitFenced || activeCommit == null || boundaryCrossings != 0
                || consumerThread != Thread.currentThread() || activeCommit.deliveryThread != Thread.currentThread())
            throw new CollectionIntegrityException("C2_NO_ACTIVE_COMMIT");
        Delivery delivery = activeCommit;
        var partition = new org.apache.kafka.common.TopicPartition(delivery.partition.topic(), delivery.partition.partition());
        if (offsets.size() != 1 || !offsets.containsKey(partition) || offsets.get(partition) == null
                || offsets.get(partition).offset() != delivery.offset + 1
                || !offsets.get(partition).metadata().isEmpty())
            throw new CollectionIntegrityException("C2_COMMIT_CANDIDATE");
        if (delivery.generation == null || !delivery.generation.equals(commitGeneration)
                || revoked.contains(delivery.partition) || unknown || !delivery.stored || !delivery.intent)
            throw new CollectionIntegrityException("C2_STALE_OWNERSHIP");
        long next = scope.intervals().get(delivery.partition).start();
        for (var row : durable.get(delivery.partition).entrySet()) {
            if (row.getKey() > delivery.offset) break;
            if (row.getKey() != next || !row.getValue()) throw new CollectionIntegrityException("B2_UNRESOLVED_PREFIX");
            next++;
        }
        if (next != delivery.offset + 1) throw new CollectionIntegrityException("B2_UNRESOLVED_PREFIX");
    }
    synchronized void boundarySuccess() {
        if (activeCommit == null || boundaryCrossings != 0 || consumerThread != Thread.currentThread())
            throw new CollectionIntegrityException("C2_NO_ACTIVE_COMMIT");
        boundaryCrossings = 1;
    }
    synchronized void commitFailure() {
        unknown = true;
        if (scope != null) revoked.addAll(scope.intervals().keySet());
    }

    synchronized void requireDedicatedScope() {
        if (scope == null) throw new CollectionIntegrityException("C1_DEDICATED_LEDGER_REQUIRED");
        requireWritable(); strict = true;
    }

    public synchronized void bindDedicated(CollectionRunSpec spec) {
        if (scope == null || !scope.runId().equals(spec.runId()) || !scope.schemaSha256().equals(spec.schemaBundleSha256()))
            throw new CollectionIntegrityException("C1_LEDGER_SCOPE_BINDING");
        requireDedicatedScope();
    }

    private void requireWritable() {
        if (frozen) throw new CollectionIntegrityException("C1_LEDGER_FROZEN");
        if (unavailable) throw new CollectionIntegrityException("B2_LEDGER_UNAVAILABLE");
    }

    /** Freezes even a failed seal; original bytes are never salvaged or regenerated. */
    public synchronized Map<String, byte[]> sealOriginal() {
        if (scope == null || !strict) throw new CollectionIntegrityException("C1_LEDGER_NOT_BOUND");
        requireWritable(); frozen = true;
        if (unknown || ackReturned != deliveries || !revoked.isEmpty() || pending.values().stream().anyMatch(count -> count != 0))
            throw new CollectionIntegrityException("C1_LEDGER_INCOMPLETE");
        for (var interval : scope.intervals().entrySet()) {
            long start = interval.getValue().start(), end = interval.getValue().endExclusive();
            if (start == end) continue;
            var states = durable.get(interval.getKey());
            if (states == null || states.size() != end - start || states.firstKey() != start
                    || states.lastKey() != end - 1 || states.containsValue(false)
                    || acknowledged.getOrDefault(interval.getKey(), start) != end)
                throw new CollectionIntegrityException("C1_LEDGER_INCOMPLETE");
        }
        var result = new java.util.LinkedHashMap<String, byte[]>();
        try (var files = Files.list(root)) {
            var paths = files.sorted().toList();
            if (paths.size() != sequence || originalHashes.size() != sequence) throw new IOException("sequence");
            for (int index = 0; index < paths.size(); index++) {
                Path path = paths.get(index);
                String name = String.format(java.util.Locale.ROOT, "%06d.json", index + 1);
                if (!path.getFileName().toString().equals(name) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                        || Files.size(path) > 8192) throw new IOException("identity");
                byte[] bytes = Files.readAllBytes(path);
                if (!CanonicalJson.sha256(bytes).equals(originalHashes.get(name))) throw new IOException("bytes");
                var node = mapper.readTree(bytes);
                if (node.path("sequence").asInt() != index + 1 || !ledgerId.equals(node.path("ledger_id").asText()))
                    throw new IOException("binding");
                result.put(name, bytes);
            }
        } catch (IOException | RuntimeException failure) {
            unavailable = true;
            throw new CollectionIntegrityException("C1_LEDGER_ORIGINAL_INVALID", failure);
        }
        return java.util.Collections.unmodifiableMap(result);
    }

    /** Callback failures invalidate the whole composition, including partitions not yet observed. */
    public synchronized void callbackFailed() {
        if (perPoll != null) { perPoll.interrupted("CALLBACK_FAILED"); return; }
        if (scope == null) return;
        requireWritable();
        revoked.addAll(scope.intervals().keySet());
        if (!unavailable) {
            for (Partition partition : scope.intervals().keySet())
                append(Map.of("phase", "REVOKED", "topic", partition.topic(), "partition", partition.partition()));
        }
    }

    private void append(Map<String, Object> material) {
        requireWritable();
        rowBudget.run();
        if (unavailable || sequence >= limit) { unavailable = true; throw new CollectionIntegrityException("B2_LEDGER_UNAVAILABLE"); }
        Map<String, Object> row = new HashMap<>(material);
        row.put("schema_version", offlineSink == null ? VERSION : "f1-b2-delivery-ledger-v2");
        row.put("sequence", sequence + 1);
        row.put("ledger_id", ledgerId);
        row.put("record_ref", "b2-record-" + (sequence + 1)); row.put("collection_run_id", scope.runId().toString());
        row.put("scope_sha256", scope.scopeSha256()); row.put("schema_bundle_sha256", scope.schemaSha256());
        row.put("at", new DateTimeFormatterBuilder().appendInstant(6).toFormatter().format(clock.instant()));
        try {
            byte[] bytes = (mapper.writeValueAsString(row) + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (bytes.length > 8192) throw new IOException("B2_RECORD_LIMIT");
            if (offlineSink != null) {
                offlineSink.append(bytes);
                originalHashes.put(String.format(java.util.Locale.ROOT, "%06d.json", ++sequence),
                        CanonicalJson.sha256(bytes));
                return;
            }
            Path path = root.resolve(String.format(java.util.Locale.ROOT, "%06d.json", ++sequence));
            try (FileChannel channel = FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            if(local!=null)local.nativeDurable(bytes,clock.instant());
            originalHashes.put(path.getFileName().toString(), CanonicalJson.sha256(bytes));
        } catch (IOException | RuntimeException failure) {
            unavailable = true;
            throw new CollectionIntegrityException("B2_LEDGER_UNAVAILABLE");
        }
    }

    public final class Delivery {
        private final Partition partition;
        private final long offset;
        private final int delivery;
        private final int attempt;
        private final Thread deliveryThread = Thread.currentThread();
        private final String generation = commitGeneration;
        private String rawHash, headerRun, source, eventId;
        private String tenantApplicability = "UNRESOLVED";
        private boolean foreignTenant;
        private boolean stored;
        private boolean intent;
        private boolean ended;
        private Delivery(Partition partition, long offset, int delivery, int attempt) {
            this.partition = partition; this.offset = offset; this.delivery = delivery; this.attempt = attempt;
        }
        public boolean foreignTenant() { return foreignTenant; }
        public void storeIntent() { synchronized (CollectorDeliveryLedger.this) { write("STORE_INTENT", Map.of()); } }
        void stored(Map<String, Object> proof) {
            synchronized (CollectorDeliveryLedger.this) {
                if (stored || ended) throw new CollectionIntegrityException("B2_DELIVERY_STATE");
                if (!scope.schemaSha256().equals(proof.get("schema_bundle_sha256"))
                        || !scope.runId().toString().equals(proof.get("collection_run_id")))
                    throw new CollectionIntegrityException("B2_STORE_SCOPE_BINDING");
                write("STORE_DURABLE", proof);
                String key = partition.topic() + ":" + partition.partition() + ":" + offset;
                int left = pending.compute(key, (ignored, value) -> value - 1);
                durable.get(partition).put(offset, left == 0); stored = true;
            }
        }
        /** Held through the framework call so a revocation cannot race admission. */
        public void acknowledge(Runnable acknowledgment) {
            synchronized (CollectorDeliveryLedger.this) {
                if (!stored || intent || ended || revoked.contains(partition)) throw new CollectionIntegrityException("B2_ACK_NOT_ELIGIBLE");
                if (strict && Thread.currentThread() != deliveryThread) throw new CollectionIntegrityException("C1_ASYNC_ACK_FORBIDDEN");
                long expected = scope.intervals().get(partition).start();
                for (var row : durable.get(partition).entrySet()) {
                    if (row.getKey() > offset) break;
                    if (row.getKey() != expected || !row.getValue()) throw new CollectionIntegrityException("B2_UNRESOLVED_PREFIX");
                    expected++;
                }
                if (expected != offset + 1) throw new CollectionIntegrityException("B2_UNRESOLVED_PREFIX");
                write("ACK_INTENT", Map.of("next_offset", offset + 1)); intent = true;
                if (commitFenced && activeCommit != null) throw new CollectionIntegrityException("C2_NESTED_ACK");
                if (commitFenced) { activeCommit = this; boundaryCrossings = 0; }
                try {
                    acknowledgment.run();
                    if (commitFenced && boundaryCrossings != 1)
                        throw new CollectionIntegrityException("C2_ACK_WITHOUT_COMMIT");
                }
                catch (RuntimeException failure) {
                    unknown = true;
                    if (strict) revoked.add(partition);
                    ended = true;
                    try { write("ACK_UNKNOWN", Map.of("broker_state", "UNVERIFIED")); }
                    catch (RuntimeException evidenceFailure) { failure.addSuppressed(evidenceFailure); }
                    throw failure;
                }
                finally { if (commitFenced) activeCommit = null; }
                ended = true;
                write("ACK_RETURNED", Map.of("broker_state", "UNVERIFIED"));
                ackReturned++;
                acknowledged.merge(partition, offset + 1, Math::max);
            }
        }
        public void failed() {
            synchronized (CollectorDeliveryLedger.this) {
                if (frozen) throw new CollectionIntegrityException("C1_LEDGER_FROZEN");
                unknown = true;
                revoked.add(partition);
                if (unavailable) return;
                write("PROCESSING_UNKNOWN", Map.of("broker_state", "UNVERIFIED"));
            }
        }
        private void write(String phase, Map<String, Object> data) {
            Map<String, Object> row = new HashMap<>();
            row.put("phase", phase); row.put("delivery_ref", "delivery-" + delivery); row.put("delivery_sequence", attempt);
            row.put("topic", partition.topic()); row.put("partition", partition.partition()); row.put("offset", offset);
            row.put("received_bytes_sha256", rawHash); row.put("header_run_id", headerRun);
            row.put("telemetry_source", source); row.put("event_id", eventId); row.put("data", data);
            append(row);
        }
    }
}
