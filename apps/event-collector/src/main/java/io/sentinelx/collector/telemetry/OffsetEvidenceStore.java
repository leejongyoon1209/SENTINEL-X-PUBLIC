package io.sentinelx.collector.telemetry;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/** Durable per-partition processing evidence. It never claims broker acknowledgement as committed. */
public final class OffsetEvidenceStore {
    private final Path path;
    private final ObjectMapper mapper;
    private final UUID runId;
    private final DurableCollectionStore lifecycle;
    private final Map<Key, State> states = new HashMap<>();
    public OffsetEvidenceStore(Path root, UUID runId, ObjectMapper mapper) {
        this(root, runId, mapper, null);
    }
    public OffsetEvidenceStore(Path root, UUID runId, ObjectMapper mapper, DurableCollectionStore lifecycle) {
        if(lifecycle==null) {
            try { ResearchCollectorRoot.rejectUnguarded(root); }
            catch(IOException error) {throw new CollectionIntegrityException("C1_OFFSET_GUARD_UNAVAILABLE",error);}
        } else lifecycle.requireOffsetRoot(root,runId);
        this.path = root.toAbsolutePath().normalize().resolve("runs").resolve(runId.toString()).resolve("offsets.json");
        this.mapper=mapper; this.runId=runId; this.lifecycle=lifecycle; load();
    }
    public synchronized void processed(TransportMetadata transport, IngestResult result) {
        requireWritable();
        if (transport.topic()==null || transport.partition()==null || transport.offset()==null)
            throw new CollectionIntegrityException("Kafka transport metadata is required");
        Key key = new Key(transport.topic(), transport.partition());
        State old = states.get(key);
        if (old != null && transport.offset() > old.last + 1) {
            states.put(key, old.withGap()); persist();
            throw new CollectionIntegrityException("non-contiguous Kafka offset observed");
        }
        State next = old == null ? State.first(transport.offset()) : old.observe(transport.offset());
        next = next.outcome(result.status());
        states.put(key, next); persist();
    }
    public synchronized void acknowledgementRequested(String topic, int partition, long offset) {
        requireWritable();
        Key key = new Key(topic, partition);
        State old=states.get(key);
        if (old == null || offset > old.last) throw new CollectionIntegrityException("ack before durable processing evidence");
        states.put(key, old.withAck(offset)); persist();
    }
    public synchronized void collectorFailure(String topic, int partition) {
        requireWritable();
        Key key = new Key(topic, partition);
        State old=states.get(key);
        states.put(key, old == null ? State.failureOnly() : old.withFailure()); persist();
    }
    private void persist() {
        try {
            Files.createDirectories(path.getParent());
            ObjectNode root=mapper.createObjectNode(); root.put("collection_run_id",runId.toString());
            var partitions=root.putArray("partitions");
            states.entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(entry->{
                ObjectNode n=partitions.addObject(); State s=entry.getValue();
                n.put("topic",entry.getKey().topic); n.put("partition",entry.getKey().partition);
                if(s.first==null)n.putNull("first_observed_offset");else n.put("first_observed_offset",s.first);
                if(s.last==null)n.putNull("last_processed_offset");else n.put("last_processed_offset",s.last);
                if(s.ack==null)n.putNull("acknowledgement_requested_through");else n.put("acknowledgement_requested_through",s.ack);
                n.put("processed_deliveries",s.processed); n.put("duplicate_deliveries",s.duplicates);
                n.put("quarantined_records",s.quarantined); n.put("conflicts",s.conflicts);
                n.put("collector_failures",s.failures); n.put("gap_count",s.gaps);
                var ranges=n.putArray("processed_ranges");
                if(s.first!=null){var range=ranges.addObject();range.put("first",s.first);range.put("last",s.last);}
            });
            byte[] bytes=(mapper.writeValueAsString(root)+"\n").getBytes(StandardCharsets.UTF_8);
            Path temp=path.resolveSibling(path.getFileName()+".tmp");
            Files.write(temp,bytes,StandardOpenOption.CREATE,StandardOpenOption.TRUNCATE_EXISTING,StandardOpenOption.WRITE);
            try { Files.move(temp,path,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING); }
            catch(java.nio.file.AtomicMoveNotSupportedException e){Files.move(temp,path,StandardCopyOption.REPLACE_EXISTING);}
        } catch(IOException e){throw new CollectionIntegrityException("offset evidence persistence failed",e);}
    }
    private void requireWritable(){if(lifecycle!=null)lifecycle.requireOffsetEvidenceWritable();}
    private void load(){
        if(!Files.exists(path))return;
        try{JsonNode root=mapper.readTree(Files.readAllBytes(path));
            if(!runId.toString().equals(root.path("collection_run_id").asText()))throw new CollectionIntegrityException("offset evidence run mismatch");
            for(JsonNode n:root.path("partitions")){Key k=new Key(n.path("topic").asText(),n.path("partition").asInt());
                states.put(k,new State(nullableLong(n,"first_observed_offset"),nullableLong(n,"last_processed_offset"),
                        nullableLong(n,"acknowledgement_requested_through"),n.path("processed_deliveries").asLong(),
                        n.path("duplicate_deliveries").asLong(),n.path("quarantined_records").asLong(),
                        n.path("conflicts").asLong(),n.path("collector_failures").asLong(),n.path("gap_count").asLong()));}
        }catch(IOException e){throw new CollectionIntegrityException("offset evidence load failed",e);}
    }
    private static Long nullableLong(JsonNode node,String name){JsonNode value=node.get(name);return value==null||value.isNull()?null:value.asLong();}
    private record Key(String topic,int partition) implements Comparable<Key>{public int compareTo(Key o){int c=topic.compareTo(o.topic);return c!=0?c:Integer.compare(partition,o.partition);}}
    private record State(Long first,Long last,Long ack,long processed,long duplicates,long quarantined,long conflicts,long failures,long gaps){
        static State first(long o){return new State(o,o,null,0,0,0,0,0,0);} static State failureOnly(){return new State(null,null,null,0,0,0,0,1,0);}
        State observe(long o){return new State(first==null?o:first,last==null||o>last?o:last,ack,processed,duplicates,quarantined,conflicts,failures,gaps);}
        State outcome(IngestResult.Status s){return new State(first,last,ack,processed+1,duplicates+(s==IngestResult.Status.DUPLICATE?1:0),quarantined+(s==IngestResult.Status.QUARANTINED?1:0),conflicts+(s==IngestResult.Status.CONFLICT?1:0),failures,gaps);}
        State withAck(long o){return new State(first,last,ack==null||o>ack?o:ack,processed,duplicates,quarantined,conflicts,failures,gaps);} State withFailure(){return new State(first,last,ack,processed,duplicates,quarantined,conflicts,failures+1,gaps);} State withGap(){return new State(first,last,ack,processed,duplicates,quarantined,conflicts,failures,gaps+1);}
    }
}
