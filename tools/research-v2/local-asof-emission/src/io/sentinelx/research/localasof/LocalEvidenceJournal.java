package io.sentinelx.research.localasof;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.*;
import tools.jackson.databind.ObjectMapper;

/** Explicit trusted-lab sidecar, NOT authority/custody or a Source fence.
 * No Spring component/configuration registration. Original B1/B2 bytes unchanged.
 * Caller must separately admit the fresh run, boot, clock, storage and policy.
 */
public final class LocalEvidenceJournal {
    private static final int MAX_ROW_BYTES=16384, MAX_BYTES=8*1024*1024;
    public static final String VERSION = "local-native-facts-v1";
    public record Binding(String role, String runId, String tenant, String scope,
            String boot, String writer, String clock, String service, Map<String,String> epochs) {
        public Binding {
            if (!Set.of("PRODUCER","COLLECTOR").contains(role) || scope == null || !scope.matches("[0-9a-f]{64}"))
                throw new IllegalArgumentException("LOCAL_BINDING");
            UUID.fromString(runId); UUID.fromString(tenant); UUID.fromString(boot);
            for (String s: List.of(writer,clock,service)) if(s.isBlank()) throw new IllegalArgumentException("LOCAL_BINDING");
            epochs=Map.copyOf(epochs);
            if(!epochs.keySet().equals(Set.of("SOURCE","ACTOR","ACCOUNT","INSTANCE")))
                throw new IllegalArgumentException("LOCAL_EPOCHS");
        }
    }
    private Path root;
    private final Clock clock;
    private final Binding binding;
    private final ObjectMapper mapper = new ObjectMapper();
    private final int limit;
    private final Map<String,String> inventory = new TreeMap<>();
    private int sequence;
    private long bytes;
    private String previous="0".repeat(64);
    private Instant last;
    private boolean failed, sealed;
    private final Path segmentRoot;
    private final int segmentLimit;
    private int segmentIndex=1;
    private String previousSegment="0".repeat(64);
    public LocalEvidenceJournal(Path freshRoot, Clock clock, Binding binding, int limit) throws IOException {
        this(freshRoot,clock,binding,limit,1);
    }
    public LocalEvidenceJournal(Path freshRoot, Clock clock, Binding binding, int limit, int segmentLimit) throws IOException {
        if(limit<1||limit>4096||!freshRoot.isAbsolute()||!freshRoot.normalize().equals(freshRoot)
                ||freshRoot.toString().startsWith("\\\\")) throw new IllegalArgumentException("LOCAL_ROOT_OR_LIMIT");
        if(segmentLimit<1||segmentLimit>64||segmentLimit>1&&!binding.role().equals("COLLECTOR"))
            throw new IllegalArgumentException("LOCAL_SEGMENT_LIMIT_OR_ROLE");
        this.clock=Objects.requireNonNull(clock);this.binding=Objects.requireNonNull(binding);this.limit=limit;
        this.segmentLimit=segmentLimit;
        this.segmentRoot=segmentLimit>1?freshRoot:null;
        safeParents(freshRoot.getParent());
        Files.createDirectory(freshRoot);
        root=segmentRoot==null?freshRoot:createSegment();
    }
    public Binding binding() {return binding;}
    public synchronized boolean available() {return !failed&&!sealed;}
    public boolean segmented() {return segmentRoot!=null;}
    public synchronized Path segmentNativeRoot() {
        if(!segmented())throw new IllegalStateException("LOCAL_SEGMENT_NOT_ENABLED");
        return root.resolveSibling("native");
    }
    private Path createSegment() throws IOException {
        safeParents(segmentRoot);
        Path parent=segmentRoot.resolve(String.format(Locale.ROOT,"segment-%04d",segmentIndex));
        Files.createDirectory(parent);
        return Files.createDirectory(parent.resolve("facts"));
    }

    /** Collector calls only after every owning-thread poll and ACK have completed. */
    public synchronized void rotate() throws IOException {
        if(!available()||!segmented()||sequence==0||segmentIndex>=segmentLimit)
            throw new IllegalStateException("LOCAL_SEGMENT_ROTATION_UNAVAILABLE");
        sealCurrent(false);
        try {
            segmentIndex++;
            root=createSegment();
            inventory.clear();sequence=0;bytes=0;previous="0".repeat(64);
            sealed=false;
        }catch(IOException|RuntimeException error){failed=true;throw error;}
    }

    /** Bound additional rows against bytes of the actual serialized, durably written prefix. */
    public synchronized boolean fitsAdditionalRows(int rows) {
        return available() && rows>=0 && rows<=limit-sequence && (long)rows*MAX_ROW_BYTES<=MAX_BYTES-bytes;
    }
    /** Conservative microsecond upper bound: never round a post-D instant back to D. */
    private Instant now() {
        Instant t=clock.instant(); Instant floor=t.truncatedTo(ChronoUnit.MICROS);
        return t.equals(floor)?t:floor.plusNanos(1000);
    }
    public synchronized void nativeDurable(byte[] original, Instant nativeDurable) {
        append("NATIVE", null, null, null, Map.of("original_base64",Base64.getEncoder().encodeToString(original),
                "original_sha256",hash(original),"native_durable_at",nativeDurable.toString()));
    }
    public synchronized void material(String source, String original) {
        append("MATERIAL",source,null,null,Map.of("original_base64",Base64.getEncoder().encodeToString(
                original.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
    }
    public synchronized void transition(String source, String phase, String event, Instant eventTime) {
        if(!Set.of("ACTIVATED","INTERRUPTED","ATTEMPT","FAILED","PERSISTENCE_FAILED",
                "PUBLICATION_ATTEMPT","PUBLICATION_RETURNED","PUBLICATION_UNKNOWN",
                "SAMPLE_ATTEMPT","SAMPLE_RETURNED","PARTIAL").contains(phase))
            throw new IllegalArgumentException("LOCAL_TRANSITION");
        append(phase,source,event,eventTime,Map.of());
    }
    /** Checkpoint timestamp is the ACTUAL call time; caller cannot supply a past through/known_at. */
    public synchronized void checkpoint() {append("CHECKPOINT",null,null,null,Map.of());}
    public synchronized void checkpoint(Instant notBefore) {
        append("CHECKPOINT",null,null,null,Map.of(),Objects.requireNonNull(notBefore));
    }
    /** Actual poll return, including empty polls, cursor and broker end snapshots. Not a commit receipt. */
    public synchronized void poll(String consumer, Instant started, List<Map<String,Object>> positions, List<Map<String,Object>> received) {
        append("POLL",null,null,null,Map.of("consumer_id",consumer,"started_at",started.toString(),"positions",positions,"received",received));
    }
    /** Finite local poll accounting; never an independent broker snapshot or commit. */
    public synchronized void pollBoundary(Map<String,Object> data) {
        append("POLL_B2",null,null,null,data);
    }
    /** Actual scheduler facts. PLANNED is never a successful invocation. */
    public synchronized void scheduler(Map<String,Object> data) {
        append("SCHEDULER","SYSTEM_RESOURCE",null,null,data);
    }
    public synchronized void finitePoll(String consumer, String pollId, Instant started,
            List<Map<String,Object>> positions, List<Map<String,Object>> received) {
        append("POLL",null,null,null,Map.of("consumer_id",consumer,"poll_id",pollId,
                "started_at",started.toString(),"positions",positions,"received",received));
    }
    /** Called only after the production canonical store has returned durable disposition. */
    public synchronized void stored(byte[] canonical, Map<String,Object> transport, Instant durableAt) {
        append("STORED",null,null,null,Map.of("canonical_base64",Base64.getEncoder().encodeToString(canonical),
                "transport",transport,"durable_at",durableAt.toString(),"durable_basis","PRODUCTION_STORE_RETURN_UPPER_BOUND"));
    }
    public synchronized void fail() {failed=true;}
    private void append(String kind,String source,String event,Instant eventTime,Map<String,Object> data) {
        append(kind,source,event,eventTime,data,null);
    }
    private void append(String kind,String source,String event,Instant eventTime,Map<String,Object> data,Instant notBefore) {
        if(failed||sealed)throw new IllegalStateException("LOCAL_JOURNAL_UNAVAILABLE");
        Instant checkpointAt=notBefore==null?null:now();
        if(checkpointAt!=null&&checkpointAt.isBefore(notBefore)) {
            failed=true;
            throw new IllegalStateException("R2_PILOT_CHECKPOINT_EARLY");
        }
        try {
            if(source!=null&&!Set.of("AUTH","HTTP_REQUEST","HTTP_RESPONSE","APPLICATION","DATABASE","SYSTEM_RESOURCE").contains(source))
                throw new IllegalArgumentException("LOCAL_SOURCE");
            Instant at=checkpointAt==null?now():checkpointAt;
            if(last!=null&&at.isBefore(last))throw new IllegalStateException("LOCAL_CLOCK_REVERSED");
            Map<String,Object> row=new TreeMap<>();
            row.put("version",VERSION);row.put("binding",binding);row.put("sequence",sequence+1);row.put("previous",previous);
            row.put("kind",kind);row.put("source",source);row.put("view",source==null?null:source.equals("SYSTEM_RESOURCE")?"SERVICE":"TENANT");
            row.put("event_id",event);row.put("event_time",eventTime==null?null:eventTime.toString());
            row.put("known_at",at.toString());row.put("data",data);
            byte[] raw=(mapper.writeValueAsString(row)+"\n").getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if(sequence>=limit||raw.length>MAX_ROW_BYTES||raw.length>MAX_BYTES-bytes)throw new IOException("LOCAL_LIMIT");
            safeParents(root);String name=String.format(Locale.ROOT,"%06d.json",sequence+1);
            writeNew(root.resolve(name),raw);
            inventory.put(name,hash(raw)); previous=hash(raw);sequence++;bytes+=raw.length;last=at;
        }catch(IOException|RuntimeException error){failed=true;throw new IllegalStateException("LOCAL_EVIDENCE_WRITE_FAILED",error);}
    }
    /** Post-hoc seal verifies the fixed records only. Does not backdate known_at. */
    public synchronized void seal() throws IOException {sealCurrent(true);}

    private void sealCurrent(boolean finalSegment) throws IOException {
        if(failed||sealed)throw new IllegalStateException("LOCAL_JOURNAL_UNAVAILABLE");
        sealed=true;
        try {
            safeParents(root);
            try(var files=Files.list(root)){if(files.count()!=inventory.size())throw new IOException("LOCAL_FILES_CHANGED");}
            for(var e:inventory.entrySet()) {
                Path p=root.resolve(e.getKey());
                if(!Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)||!hash(Files.readAllBytes(p)).equals(e.getValue()))
                    throw new IOException("LOCAL_BYTES_CHANGED");
            }
            Instant sealedAt=now();
            if(last!=null&&sealedAt.isBefore(last))throw new IOException("LOCAL_CLOCK_REVERSED");
            byte[] raw=mapper.writeValueAsBytes(Map.of("version",VERSION,"binding",binding,"count",sequence,
                    "head",previous,"files",inventory,"sealed_at",sealedAt.toString()));
            writeNew(root.resolve("seal.json"),raw);
            if(segmented()) {
                var pins=new TreeMap<>(inventory);
                pins.put("seal.json",hash(raw));
                byte[] descriptor=mapper.writeValueAsBytes(Map.of("version","local-finite-b2-continuation-v1",
                        "index",segmentIndex,"previous_sha256",previousSegment,"facts",pins,"final",finalSegment));
                writeNew(root.resolveSibling("segment.json"),descriptor);
                previousSegment=hash(descriptor);
                last=sealedAt;
            }
        }catch(IOException|RuntimeException error){failed=true;throw error;}
    }
    private static void writeNew(Path p,byte[] raw)throws IOException {
        try(var f=FileChannel.open(p,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)) {
            var b=ByteBuffer.wrap(raw);while(b.hasRemaining())f.write(b);f.force(true);
        }
    }
    private static void safeParents(Path p)throws IOException {
        for(;p!=null;p=p.getParent())if(!Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS)||Files.isSymbolicLink(p)
                ||Files.readAttributes(p,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS).isOther())
            throw new IOException("LOCAL_UNSAFE_PATH");
    }
    public static String hash(byte[] raw) {
        try{return HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(raw));}
        catch(java.security.NoSuchAlgorithmException e){throw new IllegalStateException("SHA256_UNAVAILABLE");}
    }
}
