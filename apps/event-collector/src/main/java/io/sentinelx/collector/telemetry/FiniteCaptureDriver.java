package io.sentinelx.collector.telemetry;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.common.TopicPartition;
import tools.jackson.databind.ObjectMapper;

/** Finite single-thread capture. No Spring, producer, ACK, group or commit capability. */
public final class FiniteCaptureDriver {
    @FunctionalInterface interface InputFactory {KafkaCaptureInput open(FiniteCaptureScope scope,Map<String,Object> config,Duration remaining);}
    @FunctionalInterface interface WriteProbe {void at(String stage) throws IOException;}
    public record Result(String classification,Path root,long received,long bytes) {}
    private final Clock clock;
    private final LongSupplier nanos;
    private final WriteProbe probe;
    public FiniteCaptureDriver() {this(Clock.systemUTC(),System::nanoTime,stage->{});}
    FiniteCaptureDriver(Clock clock,LongSupplier nanos,WriteProbe probe) {this.clock=clock;this.nanos=nanos;this.probe=probe;}

    public Result capture(FiniteCaptureScope scope,CaptureAuthority authority,AtomicBoolean cancelled) throws IOException {
        if(!scope.origin().equals("OBSERVED_SYSTEM_TELEMETRY")) fail("CAPTURE_RUNTIME_ORIGIN_REQUIRED");
        long authorityStart=nanos.getAsLong();
        return capture(scope,authority,(s,p,budget)->KafkaCaptureInput.open(s,p,budget,
            ()->check(scope,authority,cancelled,authorityStart)),cancelled);
    }
    Result capture(FiniteCaptureScope scope,CaptureAuthority authority,InputFactory factory,AtomicBoolean cancelled) throws IOException {
        long start=nanos.getAsLong();
        checkLocal(scope,cancelled,start);
        Map<String,Object> properties=Map.copyOf(authority.authorize(scope));
        KafkaCaptureInput.configuration(scope,properties); // Before root creation or broker/client construction.
        check(scope,authority,cancelled,start);
        var mapper=FiniteCaptureScope.mapper();
        var spec=scope.spec(clock.instant().truncatedTo(java.time.temporal.ChronoUnit.MICROS));
        Path workspace=Path.of(scope.workspace());
        ResearchCollectorRoot.provisionCapture(workspace,scope.digest());
        ResearchCollectorRoot owned=ResearchCollectorRoot.claimCapture(workspace,spec,scope.rootScope(),scope.fixtureSha256(),scope.origin());
        Path root=owned.path();Path receipts=root.resolve("capture-receipts");
        Journal journal=null;
        DurableCollectionStore store=null;KafkaCaptureInput input=null;
        long count=0,bytes=0,polled=0,polledBytes=0,discarded=0;boolean inputClosed=false,storeClosed=false;
        RuntimeException primary=null;IOException ioPrimary=null;
        try {
            store=DurableCollectionStore.openDedicatedOffline(owned,spec,mapper,stage->probe.at("NATIVE_"+stage.name()));
            Files.createDirectory(receipts);journal=new Journal(receipts,scope,mapper,clock,owned);
            journal.append("ENROLLED",Map.of("broker_state","UNVERIFIED","commit_policy","FORBIDDEN"));
            probe.at("ENROLLED");
            var core=new TelemetryCollectorCore(mapper,clock,spec,store);
            check(scope,authority,cancelled,start);owned.requireOwned();
            input=factory.open(scope,properties,remaining(scope,start,KafkaCaptureInput.IDENTITY_MILLIS));
            probe.at("INPUT_OPENED");
            check(scope,authority,cancelled,start);
            Set<TopicPartition> partitions=Set.copyOf(scope.ranges().stream().map(FiniteCaptureScope.Range::key).toList());
            if(!input.subscription().isEmpty()) fail("CAPTURE_SUBSCRIPTION_FORBIDDEN");
            input.assign(partitions);requireAssignment(input,partitions);
            var cursor=new HashMap<TopicPartition,Long>();var ranges=new HashMap<TopicPartition,FiniteCaptureScope.Range>();
            var physical=new HashMap<String,String>();
            var discardedOffsets=new java.util.HashSet<String>();
            bounds(input,scope,start);
            for(var range:scope.ranges()) {
                input.seek(range.key(),range.start());cursor.put(range.key(),range.start());ranges.put(range.key(),range);
                if(range.start()==range.endExclusive())input.pause(List.of(range.key()));
            }
            probe.at("ASSIGNED_AND_SEEKED");
            // Watchdog only wakes the owned poll, never closes a foreign consumer or interrupts a disk write.
            try(var timer=java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r->{
                Thread t=new Thread(r,"finite-capture-watchdog");t.setDaemon(true);return t;})) {
                var source=input;
                timer.scheduleAtFixedRate(()->{
                    if(cancelled.get() || Thread.currentThread().isInterrupted()
                            || nanos.getAsLong()-start>=scope.durationMillis()*1_000_000L) source.wakeup();
                },1,1,java.util.concurrent.TimeUnit.MILLISECONDS);
                try {
                    while(scope.ranges().stream().anyMatch(r->cursor.get(r.key())<r.endExclusive())) {
                        check(scope,authority,cancelled,start);owned.requireOwned();requireAssignment(input,partitions);
                        org.apache.kafka.clients.consumer.ConsumerRecords<byte[],byte[]> records;
                        try {records=input.poll(remaining(scope,start,scope.pollMillis()));}
                        catch(org.apache.kafka.common.errors.WakeupException error) {
                            check(scope,authority,cancelled,start);throw new CollectionIntegrityException("CAPTURE_UNEXPECTED_WAKEUP",error);
                        }
                        check(scope,authority,cancelled,start);requireAssignment(input,partitions);
                        for(var record:records) {
                            check(scope,authority,cancelled,start);owned.requireOwned();requireAssignment(input,partitions);
                            var tp=new TopicPartition(record.topic(),record.partition());var range=ranges.get(tp);
                            if(range==null || record.offset()<range.start())
                                fail("CAPTURE_RECORD_OUTSIDE_RANGE");
                            // Bound ALL returned wire material, including discarded later backlog.
                            if(++polled>scope.maxRecords())fail("CAPTURE_RECORD_LIMIT");
                            long length=record.value()==null?0:record.value().length;
                            if(record.key()!=null)length+=record.key().length;
                            int headers=0;
                            for(var h:record.headers()) {
                                if(++headers>4 || h.value()==null || h.value().length>128 || h.key().length()>80)
                                    fail("CAPTURE_HEADERS");
                                length+=h.value().length+h.key().length();
                            }
                            if(record.value()==null || length>scope.maxRecordBytes() || length>scope.maxBytes()-polledBytes)
                                fail("CAPTURE_BYTE_LIMIT");
                            polledBytes+=length;
                            if(record.offset()>=range.endExclusive()) {
                                // Ordinary buffered overshoot is harmless only AFTER this exact range
                                // is disposed. Never parse, hash, retain or count its payload as capture.
                                if(cursor.get(tp)!=range.endExclusive())fail("CAPTURE_OFFSET_GAP");
                                if(!discardedOffsets.add(record.topic()+":"+record.partition()+":"+record.offset()))
                                    fail("CAPTURE_OFFSET_DUPLICATE");
                                discarded++;
                                journal.append("DISCARDED_AFTER_END",Map.of("topic",record.topic(),
                                    "partition",record.partition(),"offset",record.offset(),"bytes",length));
                                continue;
                            }
                            count++;
                            bytes+=length;
                            journal.append("RECEIVED",Map.of("topic",record.topic(),"partition",record.partition(),
                                    "offset",record.offset(),"bytes",length,"wire_sha256",CanonicalJson.sha256(record.value())));
                            // Before retaining any original payload, use the existing privacy/schema validator.
                            SourceObservation parsed;
                            try {parsed=new SourceObservationValidator(mapper).parse(record.value());}
                            catch(TelemetryValidationException error) {throw new CollectionIntegrityException("CAPTURE_SOURCE_INVALID",error);}
                            scope.requireRecordAuthority(parsed);
                            if(!parsed.schema().topic().equals(record.topic()))fail("CAPTURE_SOURCE_TOPIC");
                            if(parsed.eventTime().isAfter(clock.instant()))fail("CAPTURE_EVENT_TIME");
                            if(scope.service()!=null && !java.util.Arrays.equals(record.key(),
                                    (scope.service().serviceId()+":"+scope.service().instanceId()).getBytes(StandardCharsets.UTF_8)))
                                fail("CAPTURE_SERVICE_KEY");
                            if(record.key()!=null) {
                                String key=new String(record.key(),StandardCharsets.UTF_8);
                                if(scope.service()==null && !key.equals(parsed.eventId().toString()) && !key.equals(scope.tenantId())
                                        && !key.equals(parsed.correlation().path("request_id").asText()))fail("CAPTURE_KEY_POLICY");
                            }
                            var headerList=new ArrayList<Map<String,Object>>();
                            for(var h:record.headers()) {
                                if(!h.key().equals(KafkaAuthTelemetryListener.RUN_ID_HEADER)
                                        || !java.util.Arrays.equals(h.value(),scope.runId().getBytes(StandardCharsets.US_ASCII)))
                                    fail("CAPTURE_RUN_HEADER");
                                headerList.add(Map.of("key",h.key(),"value_base64",Base64.getEncoder().encodeToString(h.value())));
                            }
                            if(headerList.size()!=1)fail("CAPTURE_RUN_HEADER");
                            if((record.serializedKeySize()!=-1 && record.serializedKeySize()!=(record.key()==null?-1:record.key().length))
                                    || (record.serializedValueSize()!=-1 && record.serializedValueSize()!=record.value().length))
                                fail("CAPTURE_RECORD_METADATA");
                            var original=new HashMap<String,Object>();
                            original.put("topic",record.topic());original.put("partition",record.partition());original.put("offset",record.offset());
                            original.put("timestamp",record.timestamp());original.put("timestamp_type",record.timestampType().name());
                            original.put("leader_epoch",record.leaderEpoch().orElse(-1));original.put("headers",headerList);
                            original.put("serialized_key_size",record.serializedKeySize());original.put("serialized_value_size",record.serializedValueSize());
                            original.put("key_base64",record.key()==null?null:Base64.getEncoder().encodeToString(record.key()));
                            original.put("value_base64",Base64.getEncoder().encodeToString(record.value()));
                            String identity=record.topic()+":"+record.partition()+":"+record.offset();
                            String digest=CanonicalJson.sha256(mapper.valueToTree(original));
                            String prior=physical.putIfAbsent(identity,digest);
                            Path originals=root.resolve("capture-original");
                            if(!Files.exists(originals))Files.createDirectory(originals);
                            ResearchCollectorRoot.safeAncestors(originals);
                            ResearchCollectorRoot.writeNew(originals.resolve(String.format("%06d.json",count)),CanonicalJson.bytes(mapper.valueToTree(original)));
                            if(prior!=null && !prior.equals(digest))fail("CAPTURE_OFFSET_CONFLICT");
                            if(prior!=null)fail("CAPTURE_OFFSET_DUPLICATE");
                            if(record.offset()!=cursor.get(tp) && prior==null)fail("CAPTURE_OFFSET_GAP");
                            journal.append("STORE_PENDING",Map.of("record",count,"original_sha256",digest));
                            probe.at("BEFORE_STORE");
                            var disposition=core.ingest(record.value(),new TransportMetadata(record.topic(),record.partition(),record.offset()));
                            probe.at("AFTER_STORE");
                            var proof=core.deliveryProof(disposition);
                            if(disposition.status()!=IngestResult.Status.ACCEPTED && disposition.status()!=IngestResult.Status.DUPLICATE)
                                fail("CAPTURE_NATIVE_REJECTED");
                            journal.append("DURABLE_DISPOSITION",Map.of("record",count,"proof",proof,"physical_replay",prior!=null));
                            check(scope,authority,cancelled,start);
                            if(prior==null)cursor.put(tp,record.offset()+1);
                            if(cursor.get(tp)==range.endExclusive())input.pause(List.of(tp));
                        }
                    }
                } finally {timer.shutdownNow();}
            }
            check(scope,authority,cancelled,start);requireAssignment(input,partitions);bounds(input,scope,start);
            journal.append("LOCAL_RANGE_DISPOSED",Map.of("records",count,"bytes",bytes,
                "polled_records",polled,"polled_bytes",polledBytes,"discarded_after_end",discarded,
                "broker_completeness","NOT_PROVABLE"));
            probe.at("RANGE_DISPOSED");
            input.close();inputClosed=true;check(scope,authority,cancelled,start);
            probe.at("INPUT_CLOSED");
            store.seal();store.verifySealedArtifacts();store.close();storeClosed=true;
            probe.at("NATIVE_SEAL_VERIFIED");
            export(root,owned,store.runRoot(),journal,scope,mapper);
            probe.at("AFTER_EXPORT");check(scope,authority,cancelled,start);
            return new Result("LOCAL_NONCOMMITTING_CAPTURE_EXPORTED",root,count,bytes);
        } catch(RuntimeException error) {
            primary=error;safeFailure(journal,error);throw error;
        } catch(IOException error) {
            ioPrimary=error;safeFailure(journal,error);throw error;
        } finally {
            Exception cleanup=null;
            try {if(input!=null && !inputClosed)input.close();} catch(RuntimeException error) {cleanup=error;}
            try {if(store!=null && !storeClosed)store.close();} catch(RuntimeException error) {if(cleanup==null)cleanup=error;else cleanup.addSuppressed(error);}
            try {owned.close();} catch(IOException|RuntimeException error) {if(cleanup==null)cleanup=error;else cleanup.addSuppressed(error);}
            if(cleanup!=null) {
                safeFailure(journal,cleanup);
                if(primary!=null)primary.addSuppressed(cleanup);
                else if(ioPrimary!=null)ioPrimary.addSuppressed(cleanup);
                else throw new CollectionIntegrityException("CAPTURE_CLEANUP_UNCONFIRMED",cleanup);
            }
        }
    }
    private void check(FiniteCaptureScope scope,CaptureAuthority authority,AtomicBoolean cancelled,long start) {
        checkLocal(scope,cancelled,start);
        authority.revalidate(scope,clock.instant());
    }
    // Initial authorization precedes provider revalidation; local bounds precede both.
    private void checkLocal(FiniteCaptureScope scope,AtomicBoolean cancelled,long start) {
        if(cancelled.get())fail("CAPTURE_CANCELLED");
        if(Thread.currentThread().isInterrupted())fail("CAPTURE_INTERRUPTED");
        Instant now=clock.instant();
        if(now.isBefore(Instant.parse(scope.validFrom())) || !now.isBefore(Instant.parse(scope.validUntil())))fail("CAPTURE_SCOPE_EXPIRED");
        if(nanos.getAsLong()-start<0 || nanos.getAsLong()-start>=scope.durationMillis()*1_000_000L)fail("CAPTURE_DEADLINE");
    }
    private Duration remaining(FiniteCaptureScope s,long start,int cap) {
        long ns=s.durationMillis()*1_000_000L-(nanos.getAsLong()-start);
        if(ns<=0)fail("CAPTURE_DEADLINE");
        return Duration.ofNanos(Math.min(ns,cap*1_000_000L));
    }
    private void bounds(KafkaCaptureInput input,FiniteCaptureScope s,long start) {
        var parts=s.ranges().stream().map(FiniteCaptureScope.Range::key).toList();
        var begin=input.beginnings(parts,remaining(s,start,1000));var end=input.ends(parts,remaining(s,start,1000));
        for(var r:s.ranges())if(!begin.containsKey(r.key()) || !end.containsKey(r.key())
                || begin.get(r.key())>r.start() || end.get(r.key())<r.endExclusive())fail("CAPTURE_BROKER_RANGE_UNAVAILABLE");
    }
    private static void requireAssignment(KafkaCaptureInput input,Set<TopicPartition> partitions) {
        if(!input.subscription().isEmpty() || !input.assignment().equals(partitions))fail("CAPTURE_ASSIGNMENT_CHANGED");
    }
    private static void safeFailure(Journal journal,Exception error) {
        if(journal==null)return;
        try {
            var data=new HashMap<String,Object>(Map.of("code",error instanceof CollectionIntegrityException
                && error.getMessage()!=null && error.getMessage().matches("CAPTURE_[A-Z_]+")?error.getMessage():"CAPTURE_OUTCOME_UNCERTAIN",
                "exception_type",error.getClass().getSimpleName(),"root_reusable",false));
            if(error instanceof CollectionIntegrityException known && known.identityDiagnostic()!=null)
                data.put("identity_diagnostic",known.identityDiagnostic().fields());
            var secondary=new ArrayList<Map<String,Object>>();
            for(var suppressed:error.getSuppressed())
                if(suppressed instanceof CollectionIntegrityException known && known.identityDiagnostic()!=null)
                    secondary.add(known.identityDiagnostic().fields());
            if(!secondary.isEmpty())data.put("secondary_identity_diagnostics",secondary);
            journal.append("FAILED",data);
        }
        catch(IOException|RuntimeException secondary) {error.addSuppressed(secondary);}
    }
    private static void export(Path root,ResearchCollectorRoot owned,Path nativeSource,Journal journal,
            FiniteCaptureScope scope,ObjectMapper mapper) throws IOException {
        owned.requireOwned();Path output=root.resolve("capture-export");Files.createDirectory(output);
        Path nativeRoot=output.resolve("native");Files.createDirectory(nativeRoot);
        copyTree(nativeSource,nativeRoot,owned);
        journal.append("LOCAL_EXPORT_WRITTEN",Map.of("native_manifest_sha256",CanonicalJson.sha256(Files.readAllBytes(nativeRoot.resolve("manifest.json"))),
                "broker_commit","NOT_PERFORMED","broker_completeness","NOT_PROVABLE"));
        ResearchCollectorRoot.writeNew(output.resolve("capture-binding.json"),CanonicalJson.bytes(mapper.valueToTree(Map.of(
                "version",FiniteCaptureScope.VERSION,"scope_sha256",scope.digest(),"origin",scope.origin(),
                "broker_commit","NOT_PERFORMED","p2_commit_proof","NOT_PROVABLE","custody","EXTERNALLY_UNVERIFIED"))));
        for(String name:List.of("capture-original","capture-receipts")) {
            Path target=output.resolve(name);Files.createDirectory(target);
            if(Files.exists(root.resolve(name)))copyTree(root.resolve(name),target,owned);
        }
        var files=new ArrayList<Map<String,Object>>();
        try(var paths=Files.walk(output)) {
            for(var p:paths.filter(Files::isRegularFile).limit(257).sorted().toList()) {
                if(files.size()>=256)fail("CAPTURE_EXPORT_LIMIT");
                files.add(Map.of("path",output.relativize(p).toString().replace('\\','/'),
                        "bytes",Files.size(p),"sha256",CanonicalJson.sha256(Files.readAllBytes(p))));
            }
        }
        ResearchCollectorRoot.writeNew(output.resolve("capture-manifest.json"),CanonicalJson.bytes(mapper.valueToTree(Map.of(
                "version",FiniteCaptureScope.VERSION,"scope_sha256",scope.digest(),"files",files,"status","LOCAL_BYTES_ONLY",
                "broker_commit","NOT_PERFORMED","broker_completeness","NOT_PROVABLE"))));
        var sums=new StringBuilder();
        try(var paths=Files.walk(output)) {
            for(var p:paths.filter(Files::isRegularFile).limit(258).sorted().toList())
                sums.append(CanonicalJson.sha256(Files.readAllBytes(p))).append("  ").append(output.relativize(p).toString().replace('\\','/')).append('\n');
        }
        ResearchCollectorRoot.writeNew(output.resolve("CAPTURE-SHA256SUMS.txt"),sums.toString().getBytes(StandardCharsets.UTF_8));
    }
    private static void copyTree(Path source,Path target,ResearchCollectorRoot owned) throws IOException {
        ResearchCollectorRoot.safeAncestors(source);ResearchCollectorRoot.safeAncestors(target);
        try(var paths=Files.walk(source)) {
            var entries=paths.limit(257).sorted().toList();
            if(entries.size()>256)fail("CAPTURE_EXPORT_LIMIT");
            for(var p:entries) {
                owned.requireOwned();if(p.equals(source))continue;
                if(Files.isSymbolicLink(p) || Files.readAttributes(p,java.nio.file.attribute.BasicFileAttributes.class,
                        java.nio.file.LinkOption.NOFOLLOW_LINKS).isOther())fail("CAPTURE_UNSAFE_EXPORT");
                var to=target.resolve(source.relativize(p));
                if(Files.isDirectory(p))Files.createDirectory(to);
                else {
                    if(Files.size(p)>2*1024*1024)fail("CAPTURE_EXPORT_LIMIT");
                    byte[] bytes=Files.readAllBytes(p);ResearchCollectorRoot.writeNew(to,bytes);
                    if(!java.util.Arrays.equals(bytes,Files.readAllBytes(to)))fail("CAPTURE_EXPORT_READBACK");
                }
            }
        }
    }
    static void fail(String code) {throw new CollectionIntegrityException(code);}
    static final class Journal {
        private final Path root;private final FiniteCaptureScope scope;private final ObjectMapper mapper;private final Clock clock;
        private final ResearchCollectorRoot owned;
        private int sequence;
        Journal(Path root,FiniteCaptureScope scope,ObjectMapper mapper,Clock clock,ResearchCollectorRoot owned) throws IOException {
            this.root=root;this.scope=scope;this.mapper=mapper;this.clock=clock;this.owned=owned;
            ResearchCollectorRoot.writeNew(root.resolve("scope.json"),CanonicalJson.bytes(mapper.valueToTree(scope)));
        }
        void append(String phase,Map<String,Object> data) throws IOException {
            owned.requireOwned();ResearchCollectorRoot.safeAncestors(root);
            ResearchCollectorRoot.writeNew(root.resolve(String.format("%06d.json",++sequence)),CanonicalJson.bytes(mapper.valueToTree(
                    Map.of("version",FiniteCaptureScope.VERSION,"scope_sha256",scope.digest(),"sequence",sequence,
                            "phase",phase,"at",clock.instant().toString(),"data",data))));
        }
    }
}
