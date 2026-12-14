package io.sentinelx.collector.telemetry;

import io.sentinelx.research.localasof.LocalEvidenceJournal;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.common.TopicPartition;

/** Concrete composition of existing local ports. No producer P1, admission or verifier is fabricated. */
public final class R2CollectorRuntime {
    static final List<Set<String>> TOPOLOGY=List.of(
            Set.of("sentinel.telemetry.v2.auth"),
            Set.of("sentinel.telemetry.v2.http-request","sentinel.telemetry.v2.http-response"),
            Set.of("sentinel.telemetry.v2.application"),Set.of("sentinel.telemetry.v2.database"),
            Set.of("sentinel.telemetry.v2.system-resource"));
    final Clock clock;
    final LocalEvidenceJournal evidence;
    final PerPollB2 b2;
    final CollectorDeliveryLedger router;
    private final R2CollectorConfiguration.Properties properties;
    private final Map<String,Set<String>> subscriptions=new HashMap<>();
    private final Set<String> initialized=new HashSet<>(), closedConsumers=new HashSet<>();
    private long deadline,initializationBytes;
    private int initializationRecords;
    private Instant activatedAt;
    private boolean stopping,registryStopping;
    private Long rotationDeadline;
    private final java.util.function.LongSupplier monotonic;

    R2CollectorRuntime(CollectionRunSpec spec,R2CollectorConfiguration.Properties p,Clock clock) throws IOException {
        this(spec,p,clock,System::nanoTime);
    }

    R2CollectorRuntime(CollectionRunSpec spec,R2CollectorConfiguration.Properties p,Clock clock,
                       java.util.function.LongSupplier monotonic) throws IOException {
        this.properties=p;this.clock=clock;this.monotonic=Objects.requireNonNull(monotonic);
        var epochs=new TreeMap<String,String>();spec.pseudonymEpochs().forEach((k,v)->epochs.put(k.toUpperCase(Locale.ROOT),v.keyVersion()+":"+v.keyEpoch()));
        evidence=new LocalEvidenceJournal(p.evidenceRoot(),clock,new LocalEvidenceJournal.Binding("COLLECTOR",spec.runId().toString(),
                p.tenantId().toString(),p.scopeSha256(),p.bootId().toString(),p.writerId(),p.clockId(),p.service(),epochs),4096,
                p.continuationSegments());
        b2=new PerPollB2(spec,new PerPollB2.Binding(spec.runId(),p.tenantId(),spec.schemaBundleSha256(),p.scopeSha256(),Set.copyOf(p.partitions())),
                evidence.segmented()?evidence.segmentNativeRoot():p.nativeRoot(),clock,evidence);
        // Use the same concrete fresh-directory/no-links rules as the existing journals.
        for(Path parent=p.initializationRoot().getParent();parent!=null;parent=parent.getParent())
            if(!Files.isDirectory(parent,LinkOption.NOFOLLOW_LINKS)||Files.isSymbolicLink(parent)
                    ||Files.readAttributes(parent,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS).isOther())
                throw new IOException("R2_INITIALIZATION_ROOT");
        Files.createDirectory(p.initializationRoot());router=CollectorDeliveryLedger.perPoll(b2);
    }
    void attach(TelemetryCollectorCore core) {core.observeLocal(evidence,b2);}
    synchronized void failed() {try{b2.interrupted("R2_RUNTIME_FAILED");}finally{notifyAll();}}
    long nanoTime() {return monotonic.getAsLong();}

    synchronized boolean awaitPoll(String consumer,boolean polled,long lastPoll) {
        if(Thread.currentThread().isInterrupted())
            throw new CollectionIntegrityException("R2_POLL_INTERVAL_INTERRUPTED");
        long interval=(TOPOLOGY.get(1).equals(subscriptions.get(consumer))
                ?properties.httpMinimumPollInterval():TOPOLOGY.get(4).equals(subscriptions.get(consumer))
                ?properties.systemResourceMinimumPollInterval():properties.minimumPollInterval()).toNanos();
        while(!stopping&&polled) {
            long remaining=interval-(nanoTime()-lastPoll);
            if(remaining<=0)break;
            try {java.util.concurrent.TimeUnit.NANOSECONDS.timedWait(this,remaining);}
            catch(InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new CollectionIntegrityException("R2_POLL_INTERVAL_INTERRUPTED",e);
            }
        }
        return !stopping;
    }
    synchronized boolean reservePoll(String consumer) {
        if(stopping)return false;
        if(evidence.segmented()) {
            try {
                if(rotationDeadline==null&&!b2.canReserveR2Poll(consumer))
                    rotationDeadline=System.nanoTime()+Duration.ofSeconds(15).toNanos();
                while(rotationDeadline!=null&&!stopping) {
                    long remaining=rotationDeadline-System.nanoTime();
                    if(remaining<=0||!b2.available())throw new CollectionIntegrityException("R2_ROTATION_UNCONFIRMED");
                    if(!b2.hasR2PollsInFlight()) {
                        b2.rotateR2Segment();
                        rotationDeadline=null;
                        notifyAll();
                    } else java.util.concurrent.TimeUnit.NANOSECONDS.timedWait(this,remaining);
                }
            } catch(InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new CollectionIntegrityException("R2_ROTATION_INTERRUPTED",e);
            } catch(IOException e) {
                throw new CollectionIntegrityException("R2_ROTATION_IO",e);
            }
            if(stopping)return false;
        }
        b2.reserveR2Poll(consumer);
        return true;
    }
    synchronized void releasePoll(String consumer) {b2.releaseR2Poll(consumer);notifyAll();}
    synchronized void beginStop() {stopping=true;notifyAll();}

    synchronized void awaitRegistryStop() {
        long until=System.nanoTime()+Duration.ofSeconds(15).toNanos();
        try {
            while(!registryStopping&&b2.available()) {
                long remaining=until-System.nanoTime();
                if(remaining<=0)throw new CollectionIntegrityException("R2_REGISTRY_STOP_UNCONFIRMED");
                java.util.concurrent.TimeUnit.NANOSECONDS.timedWait(this,remaining);
            }
        } catch(InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CollectionIntegrityException("R2_REGISTRY_STOP_INTERRUPTED",e);
        }
    }
    private synchronized void awaitInFlightPolls(long until) throws InterruptedException {
        while(b2.hasR2PollsInFlight()) {
            long remaining=until-System.nanoTime();
            if(remaining<=0||!b2.available())throw new CollectionIntegrityException("R2_INFLIGHT_STOP_UNCONFIRMED");
            java.util.concurrent.TimeUnit.NANOSECONDS.timedWait(this,remaining);
        }
        registryStopping=true;
        notifyAll();
    }
    synchronized void consumerClosed(String consumer) {
        if(!stopping||!initialized.contains(consumer)||!closedConsumers.add(consumer))
            throw new CollectionIntegrityException("R2_CONSUMER_CLOSE_UNEXPECTED");
    }

    void stopAndSeal(org.springframework.kafka.config.KafkaListenerEndpointRegistry listeners) {
        beginStop();
        long until=System.nanoTime()+Duration.ofSeconds(15).toNanos();
        var stopped=new java.util.concurrent.CountDownLatch(1);
        try {
            awaitInFlightPolls(until); // Do not wake the broker poll before its ACK/owning-thread finish.
            listeners.stop(stopped::countDown);
            if(!stopped.await(Math.max(0,until-System.nanoTime()),java.util.concurrent.TimeUnit.NANOSECONDS)
                    ||listeners.getListenerContainers().stream().anyMatch(c->c.isRunning()))
                throw new CollectionIntegrityException("R2_LISTENER_STOP_UNCONFIRMED");
            sealAfterListenerStop();
        } catch(InterruptedException e) {
            Thread.currentThread().interrupt();
            rejectStop(new CollectionIntegrityException("R2_LISTENER_STOP_INTERRUPTED",e));
        } catch(IOException|RuntimeException e) {
            rejectStop(new CollectionIntegrityException("R2_COLLECTOR_SEAL_REJECTED",e));
        }
    }
    private void rejectStop(CollectionIntegrityException primary) {
        try {failed();}catch(RuntimeException secondary){primary.addSuppressed(secondary);}
        throw primary;
    }
    synchronized void sealAfterListenerStop() throws IOException {
        if(!stopping||closedConsumers.size()!=TOPOLOGY.size()
                ||clock.instant().isBefore(properties.pilotStart().plusSeconds(240)))
            throw new CollectionIntegrityException("R2_COLLECTOR_STOP_BEFORE_CUTOFF_OR_READY");
        b2.assertComplete();
        evidence.seal();
    }
    synchronized void subscribe(String id,Set<String> topics) {
        if(!TOPOLOGY.contains(topics)||subscriptions.containsKey(id)||subscriptions.containsValue(topics))
            throw new CollectionIntegrityException("R2_FIVE_CONSUMER_TOPOLOGY");
        if(subscriptions.isEmpty())deadline=System.nanoTime()+properties.initializationTimeout().toNanos();
        subscriptions.put(id,Set.copyOf(topics));
    }
    synchronized Set<TopicPartition> expected(String id) {
        var topics=subscriptions.get(id);if(topics==null)throw new CollectionIntegrityException("R2_NOT_SUBSCRIBED");
        var result=new HashSet<TopicPartition>();for(var p:properties.partitions())if(topics.contains(p.topic()))result.add(new TopicPartition(p.topic(),p.partition()));
        return Set.copyOf(result);
    }
    synchronized void requireInitializing() {
        if(stopping||!b2.available()||System.nanoTime()-deadline>=0)throw new CollectionIntegrityException("R2_INITIALIZATION_UNAVAILABLE");
    }
    /** Called only AFTER owning-thread finite ledger closure, including listener/store/ACK completion. */
    synchronized void ready(String id) {
        requireInitializing();initialized.add(id);
        if(initialized.size()==TOPOLOGY.size()) {activatedAt=clock.instant();notifyAll();}
        while(activatedAt==null) {
            requireInitializing();
            try {java.util.concurrent.TimeUnit.NANOSECONDS.timedWait(this,Math.max(1,deadline-System.nanoTime()));}
            catch(InterruptedException ex) {Thread.currentThread().interrupt();throw new CollectionIntegrityException("R2_INITIALIZATION_INTERRUPTED",ex);}
        }
    }
    synchronized PerPollB2.PollContext context(Instant started,boolean initialization) {
        if(!initialization&&activatedAt==null)throw new CollectionIntegrityException("R2_EVALUATION_NOT_ACTIVE");
        return new PerPollB2.PollContext(started,initialization?"INITIALIZATION":"EVALUATION",initialization?null:activatedAt,properties.policySha256());
    }
    /** Init payloads are retained verbatim, separately from evaluation, before returning to the listener. */
    synchronized void retainInitialization(String id,Instant receivedAt,ConsumerRecords<?,?> records) throws IOException {
        for(var r:records) {
            if(!(r.value() instanceof byte[] bytes)||bytes.length>1024*1024||initializationRecords>=1024)
                throw new CollectionIntegrityException("R2_INITIALIZATION_RECORD_LIMIT");
            String name=String.format(Locale.ROOT,"%06d",++initializationRecords);
            var data=new TreeMap<String,Object>();data.put("version","local-r2-initialization-record-v1");
            data.put("binding",evidence.binding());data.put("policy_sha256",properties.policySha256());data.put("consumer_id",id);
            data.put("topic",r.topic());data.put("partition",r.partition());data.put("offset",r.offset());
            data.put("received_at",receivedAt.toString());data.put("raw_sha256",CanonicalJson.sha256(bytes));data.put("raw_file",name+".bin");
            byte[] metadata=CanonicalJson.bytes(new tools.jackson.databind.ObjectMapper().valueToTree(data));
            long size=(long)bytes.length+metadata.length;
            if(metadata.length>16384||size>8*1024*1024-initializationBytes)throw new CollectionIntegrityException("R2_INITIALIZATION_BYTE_LIMIT");
            writeNew(properties.initializationRoot().resolve(name+".bin"),bytes);
            writeNew(properties.initializationRoot().resolve(name+".json"),metadata);initializationBytes+=size;
        }
    }
    private static void writeNew(Path path,byte[] bytes) throws IOException {
        try(var channel=FileChannel.open(path,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)) {
            var buffer=ByteBuffer.wrap(bytes);while(buffer.hasRemaining())channel.write(buffer);channel.force(true);
        }
    }
}
