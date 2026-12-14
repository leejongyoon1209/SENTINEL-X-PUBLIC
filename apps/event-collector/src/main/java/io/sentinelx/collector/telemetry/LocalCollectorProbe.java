package io.sentinelx.collector.telemetry;

import java.lang.reflect.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.common.TopicPartition;
import io.sentinelx.research.localasof.LocalEvidenceJournal;

/** Explicit ConsumerFactory postprocessor candidate. Never registered by default.
 * Poll/ACK semantics untouched; one bounded read-only position/end snapshot per
 * successful poll. This is a local observation, not independent broker custody.
 */
public final class LocalCollectorProbe {
    private LocalCollectorProbe() {}
    // A newly assigned Kafka group can need metadata/coordinator warmup on its
    // first read-only end-offset query. Keep later polls on the original 500 ms
    // bound, including the 1 s HTTP/resource cadence. A timeout still fails closed.
    private static final Set<String> firstEndOffsetSnapshots = ConcurrentHashMap.newKeySet();
    @SuppressWarnings("unchecked")
    public static <K,V> Consumer<K,V> wrap(Consumer<K,V> original, Clock clock, LocalEvidenceJournal evidence) {
        return wrap(original,clock,evidence,null);
    }
    /** Explicit per-poll candidate; same listeners, store and ACK path as the legacy wrapper. */
    @SuppressWarnings("unchecked")
    public static <K,V> Consumer<K,V> wrap(Consumer<K,V> original, Clock clock, LocalEvidenceJournal evidence, PerPollB2 b2) {
        if(!evidence.binding().role().equals("COLLECTOR"))throw new IllegalArgumentException("LOCAL_POLL_ROLE");
        String consumerId=UUID.randomUUID().toString();
        return (Consumer<K,V>)Proxy.newProxyInstance(Consumer.class.getClassLoader(),new Class<?>[]{Consumer.class},
            (proxy,method,args)-> {
                Instant started=clock.instant();
                Object result;
                if(b2!=null) {
                    try {
                        if(method.getName().equals("poll"))started=b2.begin(consumerId,ownership(original),positions(original));
                        if(method.getName().equals("close"))b2.finish(consumerId);
                        if(Set.of("seek","seekToBeginning","seekToEnd","assign","unsubscribe","subscribe","commitAsync").contains(method.getName())) {
                            b2.interrupted("UNSUPPORTED_OWNERSHIP_OR_ASYNC_COMMIT");
                            throw new CollectionIntegrityException("LOCAL_B2_UNSUPPORTED_MUTATION");
                        }
                    }catch(RuntimeException failure){
                        try{b2.interrupted("PREFLIGHT_FAILED");}catch(RuntimeException secondary){failure.addSuppressed(secondary);}
                        throw failure;
                    }
                }
                try {result=method.invoke(original,args);}
                catch(InvocationTargetException failure) {
                    Throwable primary=failure.getCause();
                    if(b2!=null)try{b2.interrupted(method.getName().equals("poll")?"POLL_FAILED":"NATIVE_FAILED");}
                    catch(RuntimeException secondary){if(secondary!=primary)primary.addSuppressed(secondary);}
                    if(method.getName().equals("poll")) {
                        try {for(TelemetrySource s:TelemetrySource.values())evidence.transition(s.name(),"INTERRUPTED",null,null);}
                        catch(RuntimeException secondary){if(secondary!=primary)primary.addSuppressed(secondary);}
                    }
                    throw primary;
                }
                if(method.getName().equals("poll")) {
                    returned(original,clock,evidence,b2,consumerId,started,(ConsumerRecords<?,?>)result,null);
                }
                if(method.getName().equals("close")||method.getName().equals("unsubscribe"))
                    for(TelemetrySource s:TelemetrySource.values())evidence.transition(s.name(),"INTERRUPTED",null,null);
                return result;
            });
    }
    /** Explicit R2 subscribe initialization; legacy wrap overloads are unchanged. */
    public static <K,V> Consumer<K,V> wrapR2(Consumer<K,V> original,R2CollectorRuntime runtime) {
        return R2SubscribedConsumer.wrap(original,runtime);
    }
    /** Shared finite post-poll observation. Receipt is captured before any metadata/storage work. */
    static void returned(Consumer<?,?> original,Clock clock,LocalEvidenceJournal evidence,PerPollB2 b2,
            String consumerId,Instant started,ConsumerRecords<?,?> result,Instant receivedAt) {
                  try {
                    Set<TopicPartition> assigned=Set.copyOf(original.assignment());
                    if(assigned.isEmpty()||assigned.size()>64)throw new CollectionIntegrityException("LOCAL_POLL_UNASSIGNED");
                    boolean firstR2Snapshot=b2!=null&&receivedAt!=null
                            &&!firstEndOffsetSnapshots.contains(consumerId);
                    Map<TopicPartition,Long> ends=original.endOffsets(assigned,
                            firstR2Snapshot?Duration.ofSeconds(3):Duration.ofMillis(500));
                    if(firstR2Snapshot)firstEndOffsetSnapshots.add(consumerId);
                    List<Map<String,Object>> positions=new ArrayList<>(),received=new ArrayList<>();
                    for(TopicPartition p:assigned.stream().sorted(Comparator.comparing(TopicPartition::topic)
                            .thenComparingInt(TopicPartition::partition)).toList()) {
                        if(!CollectionRunSpec.REQUIRED_TOPICS.contains(p.topic())||ends.get(p)==null)
                            throw new CollectionIntegrityException("LOCAL_POLL_PARTITION");
                        positions.add(Map.of("topic",p.topic(),"partition",p.partition(),"position",
                                original.position(p,Duration.ofMillis(500)),"end",ends.get(p)));
                    }
                    for(var r:(ConsumerRecords<?,?>)result) {
                        if(!(r.value() instanceof byte[] value))throw new CollectionIntegrityException("LOCAL_POLL_BYTES");
                        received.add(Map.of("topic",r.topic(),"partition",r.partition(),"offset",r.offset(),
                                "raw_sha256",LocalEvidenceJournal.hash(value)));
                    }
                    if(b2==null)evidence.poll(consumerId,started,positions,received);
                    else {
                        Map<TopicPartition,Long> after=new HashMap<>();
                        for(var p:positions)after.put(new TopicPartition((String)p.get("topic"),(Integer)p.get("partition")),(Long)p.get("position"));
                        if(receivedAt==null)b2.returned(consumerId,ownership(original),after,result);
                        else b2.returned(consumerId,ownership(original),after,result,receivedAt);
                        evidence.finitePoll(consumerId,b2.activePollId(consumerId),started,positions,received);
                    }
                  } catch(RuntimeException failure) {
                    // Preserve a bounded, non-sensitive failure code in the native fact.
                    // The previous generic reason hid the first failed read-only snapshot.
                    String message=failure.getMessage();
                    String type=failure.getClass().getSimpleName();
                    String reason=(failure instanceof CollectionIntegrityException
                            &&message!=null&&message.matches("(?:LOCAL|R2)_[A-Z0-9_]{3,64}"))
                            ?message:"POLL_SNAPSHOT_"+(type.matches("[A-Za-z]{1,64}")?type:"OTHER");
                    if(b2!=null)try{b2.interrupted(reason);}catch(RuntimeException secondary){failure.addSuppressed(secondary);}
                    evidence.fail();throw failure;
                  }
    }
    static String ownership(Consumer<?,?> consumer) {
        var m=consumer.groupMetadata();
        if(m.generationId()<0||m.memberId().isBlank())throw new CollectionIntegrityException("LOCAL_B2_UNASSIGNED_GENERATION");
        return LocalEvidenceJournal.hash((m.groupId()+"\n"+m.generationId()+"\n"+m.memberId()+"\n"+
                m.groupInstanceId().orElse("")).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    static Map<TopicPartition,Long> positions(Consumer<?,?> consumer) {
        var assigned=Set.copyOf(consumer.assignment());
        if(assigned.isEmpty()||assigned.size()>64)throw new CollectionIntegrityException("LOCAL_B2_UNASSIGNED");
        Map<TopicPartition,Long> result=new HashMap<>();
        for(var p:assigned)result.put(p,consumer.position(p,Duration.ofMillis(500)));
        return result;
    }
}
