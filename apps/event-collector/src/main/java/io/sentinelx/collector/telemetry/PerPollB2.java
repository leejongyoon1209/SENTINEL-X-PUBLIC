package io.sentinelx.collector.telemetry;

import java.io.IOException;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.kafka.clients.consumer.*;
import org.apache.kafka.common.TopicPartition;
import io.sentinelx.research.localasof.LocalEvidenceJournal;

/** Explicit default-off local composition of unchanged finite B2 v1 ledgers.
 * Bounds are actual pre/post poll positions, NOT a future endOffsets estimate.
 * No commit, Source fence, resume, broker custody or runtime admission is issued.
 */
public final class PerPollB2 {
    /** Partition selection only. NOT an old finite Scope with its bounds silently ignored. */
    public record Binding(UUID runId, UUID tenantId, String schemaSha256, String scopeSha256,
            Set<CollectorDeliveryLedger.Partition> partitions) {
        public Binding {
            Objects.requireNonNull(runId);Objects.requireNonNull(tenantId);
            if(schemaSha256==null||!schemaSha256.matches("[0-9a-f]{64}")
                    ||scopeSha256==null||!scopeSha256.matches("[0-9a-f]{64}")
                    ||partitions.isEmpty()||partitions.size()>64)throw error("BINDING");
            partitions=Set.copyOf(partitions);
        }
    }
    /** Runtime phase is fixed at poll start; initialization is never relabelled after activation. */
    record PollContext(Instant started, String phase, Instant activatedAt, String policySha256) {}
    private record Batch(String id, String consumer, String directory, String ownership,
            Map<TopicPartition,Long> before, Instant started, Thread thread,
            CollectorDeliveryLedger ledger, Map<TopicPartition,Long> after, PollContext context,
            Instant receivedAt, Map<TransportMetadata,String> receipts) {}
    private final CollectionRunSpec spec;
    private final Binding binding;
    private final LocalEvidenceJournal evidence;
    private Path root;
    private final Clock clock;
    private final Map<String,Batch> batches = new HashMap<>();
    private final Map<TopicPartition,String> owners = new HashMap<>();
    private final Map<TopicPartition,Long> cursors = new HashMap<>();
    private final Map<String,String> generations = new HashMap<>();
    private final Map<String,Set<TopicPartition>> assignments = new HashMap<>();
    private final ThreadLocal<String> active = new ThreadLocal<>();
    // Normal finite poll: 6 native and 11 sidecar rows at max.poll.records=1.
    // Reserve for PROCESSING_UNKNOWN/ACK failure and boundary/finish as well.
    private static final int NATIVE_PER_POLL=8, SIDECAR_PER_POLL=13, FAILURE_SIDECAR=1;
    private final Set<String> reserved=new HashSet<>();
    private final AtomicInteger rows = new AtomicInteger(), deliveries = new AtomicInteger();
    private int pollSequence;
    private boolean failed;

    public PerPollB2(CollectionRunSpec spec, Binding binding,
            Path freshRoot, Clock clock, LocalEvidenceJournal evidence) throws IOException {
        this.spec=Objects.requireNonNull(spec); this.binding=Objects.requireNonNull(binding);
        this.clock=Objects.requireNonNull(clock); this.evidence=Objects.requireNonNull(evidence);
        if(!binding.runId().equals(spec.runId())
                ||!binding.schemaSha256().equals(spec.schemaBundleSha256())
                ||!evidence.binding().runId().equals(binding.runId().toString())
                ||!evidence.binding().tenant().equals(binding.tenantId().toString())
                ||!evidence.binding().scope().equals(binding.scopeSha256())
                ||!evidence.binding().role().equals("COLLECTOR"))throw error("BINDING");
        Map<String,String> epochs=new TreeMap<>();
        spec.pseudonymEpochs().forEach((p,e)->epochs.put(p.toUpperCase(Locale.ROOT),e.keyVersion()+":"+e.keyEpoch()));
        if(!epochs.equals(evidence.binding().epochs()))throw error("EPOCH_BINDING");
        if(!freshRoot.isAbsolute()||!freshRoot.normalize().equals(freshRoot)||freshRoot.toString().startsWith("\\\\"))throw error("ROOT");
        for(Path p=freshRoot.getParent();p!=null;p=p.getParent())
            if(!Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS)||Files.isSymbolicLink(p)
                    ||Files.readAttributes(p,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS).isOther())throw error("ROOT");
        Files.createDirectory(freshRoot); root=freshRoot;
    }
    private static CollectionIntegrityException error(String code){return new CollectionIntegrityException("LOCAL_B2_"+code);}
    private void check(){if(failed||!evidence.available())throw error("UNAVAILABLE");}
    public synchronized boolean available(){return !failed&&evidence.available();}
    private static List<Map<String,Object>> positions(Map<TopicPartition,Long> values){
        return values.entrySet().stream().sorted(Comparator.comparing((Map.Entry<TopicPartition,Long> e)->e.getKey().topic())
                .thenComparingInt(e->e.getKey().partition())).map(e->Map.<String,Object>of(
                    "topic",e.getKey().topic(),"partition",e.getKey().partition(),"position",e.getValue())).toList();
    }
    private Map<String,Object> header(Batch b,String phase){
        Map<String,Object> d=new TreeMap<>(); d.put("version","local-finite-poll-b2-v1");d.put("phase",phase);
        d.put("poll_id",b.id());d.put("consumer_id",b.consumer());d.put("ownership",b.ownership());
        d.put("native_directory",b.directory());d.put("started_at",b.started().toString());
        d.put("before",positions(b.before()));
        if(b.context()!=null) {
            d.put("collection_phase",b.context().phase());
            d.put("policy_sha256",b.context().policySha256());
            if(b.context().activatedAt()!=null)d.put("evaluation_activated_at",b.context().activatedAt().toString());
        }
        if(b.receivedAt()!=null)d.put("received_at",b.receivedAt().toString());
        return d;
    }
    synchronized void reserveR2Poll(String consumer) {
        check();
        if(!canReserveR2Poll(consumer))throw error("R2_POLL_RESERVE");
        reserved.add(consumer);
    }
    synchronized boolean canReserveR2Poll(String consumer) {
        check();
        int inFlight=reserved.size()+1;
        if(reserved.contains(consumer)||inFlight>5)throw error("R2_POLL_RESERVE");
        return rows.get()+inFlight*NATIVE_PER_POLL<=4096
                &&deliveries.get()+inFlight<=1024
                &&evidence.fitsAdditionalRows(inFlight*SIDECAR_PER_POLL+FAILURE_SIDECAR);
    }
    synchronized void rotateR2Segment() throws IOException {
        assertComplete();
        evidence.rotate();
        root=Files.createDirectory(evidence.segmentNativeRoot());
        rows.set(0);deliveries.set(0);pollSequence=0;
        // Ownership, assignments and cursors span all segments of this process.
    }
    synchronized void releaseR2Poll(String consumer) {reserved.remove(consumer);}
    synchronized boolean hasR2PollsInFlight() {return !reserved.isEmpty();}

    synchronized Instant begin(String consumer,String ownership,Map<TopicPartition,Long> before) {
        return begin(consumer,ownership,before,null);
    }
    synchronized Instant begin(String consumer,String ownership,Map<TopicPartition,Long> before,PollContext context) {
        check();
        try {
            finish(consumer);
            if(before.isEmpty()||before.size()>64||pollSequence>=4096)throw error("UNASSIGNED_OR_LIMIT");
            if(generations.putIfAbsent(consumer,ownership)!=null&&!generations.get(consumer).equals(ownership))throw error("OWNERSHIP_CHANGED");
            if(assignments.putIfAbsent(consumer,Set.copyOf(before.keySet()))!=null
                    &&!assignments.get(consumer).equals(before.keySet()))throw error("ASSIGNMENT_CHANGED");
            for(var e:before.entrySet()) {
                var p=e.getKey();
                if(!binding.partitions().contains(new CollectorDeliveryLedger.Partition(p.topic(),p.partition()))||e.getValue()<0)throw error("PARTITION");
                if(owners.putIfAbsent(p,consumer)!=null&&!owners.get(p).equals(consumer))throw error("COMPETING_OWNER");
                if(cursors.containsKey(p)&&!cursors.get(p).equals(e.getValue()))throw error("CURSOR_CHANGED");
            }
            String id=String.format(Locale.ROOT,"poll-%06d",++pollSequence);
            var b=new Batch(id,consumer,id,ownership,Map.copyOf(before),context==null?clock.instant():context.started(),
                    Thread.currentThread(),null,Map.of(),context,null,Map.of());
            batches.put(consumer,b);active.set(consumer);evidence.pollBoundary(header(b,"STARTED"));
            return b.started();
        }catch(RuntimeException ex){failPreserving("START_FAILED",ex);throw ex;}
    }
    synchronized void returned(String consumer,String ownership,Map<TopicPartition,Long> after,ConsumerRecords<?,?> records) {
        returned(consumer,ownership,after,records,null);
    }
    synchronized void returned(String consumer,String ownership,Map<TopicPartition,Long> after,ConsumerRecords<?,?> records,Instant receivedAt) {
        check();
        try {
            Batch b=batches.get(consumer);
            if(b==null||b.ledger()!=null||b.thread()!=Thread.currentThread()||!b.ownership().equals(ownership)
                    ||!b.before().keySet().equals(after.keySet()))throw error("OWNERSHIP_CHANGED");
            if(b.context()!=null&&records.count()>1)throw error("R2_MAX_POLL_RECORDS");
            Map<CollectorDeliveryLedger.Partition,CollectorDeliveryLedger.Interval> finite=new HashMap<>();
            for(var e:b.before().entrySet()) {
                long next=e.getValue();
                for(var r:records.records(e.getKey())) {
                    if(r.offset()!=next||!(r.value() instanceof byte[]))throw error(r.offset()<next?"DUPLICATE_OFFSET":"OFFSET_GAP");
                    next++;
                }
                if(next!=after.get(e.getKey()))throw error("UNACCOUNTED_POSITION");
                finite.put(new CollectorDeliveryLedger.Partition(e.getKey().topic(),e.getKey().partition()),new CollectorDeliveryLedger.Interval(e.getValue(),next));
            }
            if(!after.keySet().containsAll(records.partitions()))throw error("FOREIGN_PARTITION");
            var child=new CollectorDeliveryLedger(new CollectorDeliveryLedger.Scope(binding.runId(),binding.tenantId(),
                    binding.schemaSha256(),binding.scopeSha256(),finite),root.resolve(b.directory()),clock,()->{
                        if(rows.incrementAndGet()>4096)throw error("NATIVE_ROW_LIMIT");});
            child.bindDedicated(spec);child.observeLocal(evidence);
            var receipts=new HashMap<TransportMetadata,String>();
            if(receivedAt!=null)for(var r:records)receipts.put(new TransportMetadata(r.topic(),r.partition(),r.offset()),
                    CanonicalJson.sha256((byte[])r.value()));
            if(receivedAt!=null&&receivedAt.isBefore(b.started()))throw error("RECEIPT_TIME");
            b=new Batch(b.id(),consumer,b.directory(),ownership,b.before(),b.started(),b.thread(),child,Map.copyOf(after),
                    b.context(),receivedAt,Map.copyOf(receipts));
            batches.put(consumer,b);
            var d=header(b,"RETURNED");d.put("after",positions(after));d.put("received_count",records.count());
            evidence.pollBoundary(d);
        }catch(IOException|RuntimeException ex){failPreserving("RETURN_FAILED",ex);if(ex instanceof RuntimeException r)throw r;throw error("NATIVE_IO");}
    }
    synchronized CollectorDeliveryLedger.Delivery observe(ConsumerRecord<String,byte[]> record,UUID run) {
        check();
        Batch b=batches.get(active.get());
        if(b==null||b.ledger()==null||b.thread()!=Thread.currentThread())throw error("NO_ACTIVE_POLL");
        if(deliveries.incrementAndGet()>1024){interrupted("DELIVERY_LIMIT");throw error("DELIVERY_LIMIT");}
        try{return b.ledger().observe(record,run);}catch(RuntimeException ex){failPreserving("DELIVERY_FAILED",ex);throw ex;}
    }
    /** Only the active owning-thread poll may supply the original native return timestamp. */
    synchronized Instant receivedAt(TransportMetadata transport,byte[] value) {
        check();var b=batches.get(active.get());
        if(b==null||b.thread()!=Thread.currentThread()||b.receivedAt()==null
                ||!Objects.equals(b.receipts().get(transport),CanonicalJson.sha256(value))) {
            var ex=error("RECEIPT_BINDING");failPreserving("RECEIPT_BINDING",ex);throw ex;
        }
        Instant at=b.receivedAt(),floor=at.truncatedTo(java.time.temporal.ChronoUnit.MICROS);
        return at.equals(floor)?at:floor.plusNanos(1000);
    }
    /** Must run on the owning consumer thread after listeners/ACKs, before next poll or close. */
    synchronized void finish(String consumer) {
        check(); Batch b=batches.get(consumer);if(b==null)return;
        try {
            if(b.thread()!=Thread.currentThread()||b.ledger()==null)throw error("INCOMPLETE_POLL");
            var originals=b.ledger().sealOriginal();var hashes=new TreeMap<String,String>();
            originals.forEach((n,v)->hashes.put(n,CanonicalJson.sha256(v)));
            var d=header(b,"CLOSED");d.put("after",positions(b.after()));d.put("native_files",hashes);
            // Local SERVICE receipt only. The TENANT B2 projector/guard remains unchanged.
            if(b.after().keySet().stream().allMatch(p->p.topic().equals("sentinel.telemetry.v2.system-resource"))) {
                var mapper=new tools.jackson.databind.ObjectMapper();var stores=new ArrayList<String>();boolean service=true;
                for(byte[] bytes:originals.values()) {
                    var n=mapper.readTree(bytes);
                    if(n.path("phase").asText().equals("DELIVERY"))service &= n.path("telemetry_source").asText().equals("SYSTEM_RESOURCE")
                            &&n.path("data").path("tenant_applicability").asText().equals("UNRESOLVED");
                    if(n.path("phase").asText().equals("STORE_DURABLE")) {
                        service &= Set.of("ACCEPTED","DUPLICATE").contains(n.path("data").path("native_outcome").asText())
                                &&n.path("data").path("telemetry_source").asText().equals("SYSTEM_RESOURCE");
                        stores.add(n.path("record_ref").asText());
                    }
                }
                if(service)d.put("service_accounting",Map.of("version","local-service-accounting-v1","source","SYSTEM_RESOURCE",
                        "view","SERVICE","service",evidence.binding().service(),"basis","ORIGINAL_FINITE_LEDGER_SEAL",
                        "store_records",stores));
            }
            d.put("commit","UNVERIFIED");evidence.pollBoundary(d);
            cursors.putAll(b.after());batches.remove(consumer);active.remove();
        }catch(RuntimeException ex){failPreserving("CLOSURE_FAILED",ex);throw ex;}
    }
    public synchronized void assertComplete(){check();if(!batches.isEmpty()||!reserved.isEmpty()){
        var ex=error("INCOMPLETE_POLL");failPreserving("INCOMPLETE_POLL",ex);throw ex;}}
    synchronized String activePollId(String consumer){check();return batches.get(consumer).id();}
    public synchronized void interrupted(String reason){
        if(failed)return;
        failed=true;
        try{evidence.pollBoundary(Map.of("version","local-finite-poll-b2-v1","phase","FAILED","reason",reason));}
        finally{evidence.fail();}
    }
    private void failPreserving(String reason,Throwable primary){try{interrupted(reason);}catch(RuntimeException secondary){primary.addSuppressed(secondary);}}
}
