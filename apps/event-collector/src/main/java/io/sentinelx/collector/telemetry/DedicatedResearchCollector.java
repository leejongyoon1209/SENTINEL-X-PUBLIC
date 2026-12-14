package io.sentinelx.collector.telemetry;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.support.Acknowledgment;
import tools.jackson.databind.ObjectMapper;

/** Explicit package-local OFFLINE composition, never a bean or released mode.
 * No consumer/container is started. Only supplied synthetic records reach real
 * listener/store/ledger paths. External operating authority remains unavailable.
 */
final class DedicatedResearchCollector implements AutoCloseable {
    static final String FORMAT="f1-c1-dedicated-draft";
    private final ResearchCollectorRoot owned;
    private final DurableCollectionStore store;
    private final CollectorDeliveryLedger ledger;
    private final ObjectMapper mapper;
    private final CollectionRunSpec spec;
    private final CollectorCommitFence commitFence;
    private final KafkaAuthTelemetryListener auth;
    private final KafkaHttpTelemetryListener http;
    private final KafkaApplicationTelemetryListener application;
    private final KafkaDatabaseTelemetryListener database;
    private final KafkaSystemResourceTelemetryListener resource;
    private final org.springframework.kafka.listener.ConcurrentMessageListenerContainer<String,byte[]> container;
    private boolean terminal;

    private DedicatedResearchCollector(ResearchCollectorRoot owned, CollectionRunSpec spec, ObjectMapper mapper,
            Clock clock, ConcurrentKafkaListenerContainerFactory<String,byte[]> factory, boolean fenced) throws IOException {
        this.owned=owned; this.spec=spec; this.mapper=mapper;
        store=DurableCollectionStore.openDedicatedOffline(owned,spec,mapper);
        try {
            ledger=new CollectorDeliveryLedger(owned.scope(),owned.path().resolve("b2-original"),clock,4096);
            commitFence=fenced ? CollectorCommitFence.install(factory,ledger,store::requireOffsetEvidenceWritable,
                    owned.path().resolve("c2-original"),clock) : null;
            CollectorLedgerContainerPolicy.prepareFactory(factory,ledger,spec);
            var core=new TelemetryCollectorCore(mapper,clock,spec,store);
            var offsets=new OffsetEvidenceStore(owned.path(),spec.runId(),mapper,store);
            var p=new AuthCollectorProperties(true,spec.runId(),owned.path(),spec.schemaBundleSha256(),spec.collectorRevision(),spec.startedAt(),
                    spec.pseudonymEpochs().get("source").keyVersion(),spec.pseudonymEpochs().get("source").keyEpoch(),
                    spec.pseudonymEpochs().get("actor").keyVersion(),spec.pseudonymEpochs().get("actor").keyEpoch(),
                    spec.pseudonymEpochs().get("account").keyVersion(),spec.pseudonymEpochs().get("account").keyEpoch(),
                    spec.pseudonymEpochs().get("instance").keyVersion(),spec.pseudonymEpochs().get("instance").keyEpoch(),
                    null,null,null,null,null,null,false);
            auth=new KafkaAuthTelemetryListener(core,offsets,p,ledger);
            http=new KafkaHttpTelemetryListener(core,offsets,p,ledger);
            application=new KafkaApplicationTelemetryListener(core,offsets,p,ledger);
            database=new KafkaDatabaseTelemetryListener(core,offsets,p,ledger);
            resource=new KafkaSystemResourceTelemetryListener(core,offsets,p,ledger);
            container=factory.createContainer(owned.scope().intervals().keySet().stream()
                    .map(CollectorDeliveryLedger.Partition::topic).distinct().sorted().toArray(String[]::new));
            container.setupMessageListener((org.springframework.kafka.listener.AcknowledgingMessageListener<String,byte[]>)
                    (record,acknowledgment)->{
                        try {receiveOffline(record,acknowledgment);}
                        catch(IOException error) {throw new CollectionIntegrityException("C1_OWNERSHIP_UNCONFIRMED",error);}
                    });
            // Endpoint postprocessors run after factory customizers in Spring.
            // Revalidate the actual completed container; never start it here.
            CollectorLedgerContainerPolicy.requirePrepared(container,ledger);
        } catch(IOException|RuntimeException error) {store.close();throw error;}
    }

    static DedicatedResearchCollector openOffline(ResearchCollectorRoot owned, CollectionRunSpec spec,
            ObjectMapper mapper, Clock clock, ConcurrentKafkaListenerContainerFactory<String,byte[]> factory) throws IOException {
        return open(owned,spec,mapper,clock,factory,false);
    }

    /** Controlled offline consumer doubles only; not a runnable operating mode. */
    static DedicatedResearchCollector openFencedOffline(ResearchCollectorRoot owned, CollectionRunSpec spec,
            ObjectMapper mapper, Clock clock, ConcurrentKafkaListenerContainerFactory<String,byte[]> factory) throws IOException {
        return open(owned,spec,mapper,clock,factory,true);
    }
    private static DedicatedResearchCollector open(ResearchCollectorRoot owned, CollectionRunSpec spec,
            ObjectMapper mapper, Clock clock, ConcurrentKafkaListenerContainerFactory<String,byte[]> factory,
            boolean fenced) throws IOException {
        try {return new DedicatedResearchCollector(owned,spec,mapper,clock,factory,fenced);}
        catch(IOException|RuntimeException error) {
            try {owned.close();} catch(IOException secondary) {error.addSuppressed(secondary);}
            throw error;
        }
    }

    synchronized void receiveOffline(ConsumerRecord<String,byte[]> record, Acknowledgment acknowledgment) throws IOException {
        if(terminal) ResearchCollectorRoot.fail("C1_TERMINAL_NO_REPLAY");
        try {
            owned.requireOwned();
            switch(record.topic()) {
            case "sentinel.telemetry.v2.auth" -> auth.receive(record,acknowledgment);
            case "sentinel.telemetry.v2.http-request", "sentinel.telemetry.v2.http-response" -> http.receive(record,acknowledgment);
            case "sentinel.telemetry.v2.application" -> application.receive(record,acknowledgment);
            case "sentinel.telemetry.v2.database" -> database.receive(record,acknowledgment);
            case "sentinel.telemetry.v2.system-resource" -> resource.receive(record,acknowledgment);
            default -> ResearchCollectorRoot.fail("C1_TOPIC_UNSUPPORTED");
            }
        } catch(IOException|RuntimeException error) {
            terminal=true;
            try {ledger.callbackFailed();} catch(RuntimeException secondary) {error.addSuppressed(secondary);}
            throw error;
        }
    }

    synchronized void sealDraft(Path destination) throws IOException {
        sealDraft(destination,()->{});
    }
    @FunctionalInterface interface ExportFault {void afterSidecars() throws IOException;}
    synchronized void sealDraft(Path destination, ExportFault fault) throws IOException {
        if(terminal) ResearchCollectorRoot.fail("C1_TERMINAL_NO_REPLAY");
        if(container.isRunning()) ResearchCollectorRoot.fail("C1_OPERATIONAL_START_UNAVAILABLE");
        terminal=true; owned.requireOwned();
        Map<String,byte[]> commits=commitFence==null ? Map.of() : commitFence.sealOriginal();
        Map<String,byte[]> originals=ledger.sealOriginal();
        store.seal(); store.verifySealedArtifacts();
        ResearchCollectorRoot.safeAncestors(destination.getParent());
        if(!destination.isAbsolute() || !destination.normalize().equals(destination)) ResearchCollectorRoot.fail("C1_UNSAFE_EXPORT");
        Files.createDirectory(destination);
        Path nativeRoot=destination.resolve("native");Files.createDirectory(nativeRoot);
        try(var paths=Files.walk(store.runRoot())) {
            for(Path source:paths.sorted().toList()) {
                if(source.equals(store.runRoot()))continue;
                Path target=nativeRoot.resolve(store.runRoot().relativize(source));
                if(Files.isSymbolicLink(source) || Files.readAttributes(source,java.nio.file.attribute.BasicFileAttributes.class,
                        java.nio.file.LinkOption.NOFOLLOW_LINKS).isOther()) ResearchCollectorRoot.fail("C1_UNSAFE_EXPORT_SOURCE");
                if(Files.isDirectory(source)) Files.createDirectory(target);
                else {
                    ResearchCollectorRoot.writeNew(target,Files.readAllBytes(source));
                }
            }
        }
        Path sidecars=destination.resolve("research-b2");Files.createDirectory(sidecars);
        for(var entry:originals.entrySet()) ResearchCollectorRoot.writeNew(sidecars.resolve(entry.getKey()),entry.getValue());
        var marker=Map.of("format",FORMAT,"origin","SYNTHETIC","run_id",spec.runId().toString(),
                "tenant_id",owned.scope().tenantId().toString(),"fixture_sha256",owned.fixtureSha256(),
                "scope_sha256",owned.scope().scopeSha256(),"schema_bundle_sha256",spec.schemaBundleSha256());
        ResearchCollectorRoot.writeNew(sidecars.resolve("dedicated.json"),CanonicalJson.bytes(mapper.valueToTree(marker)));
        if(commitFence!=null) {
            Path commitRoot=destination.resolve("research-c2");Files.createDirectory(commitRoot);
            for(var entry:commits.entrySet()) ResearchCollectorRoot.writeNew(commitRoot.resolve(entry.getKey()),entry.getValue());
        }
        fault.afterSidecars(); // controlled fault hook, no production caller/activation
        List<Map<String,Object>> inventory=new ArrayList<>();
        try(var paths=Files.walk(destination)) {
            for(Path path:paths.filter(Files::isRegularFile).sorted().toList()) {
                byte[] bytes=Files.readAllBytes(path);
                inventory.add(Map.of("path",relative(destination,path),"bytes",bytes.length,"sha256",CanonicalJson.sha256(bytes)));
            }
        }
        ResearchCollectorRoot.writeNew(destination.resolve("draft-manifest.json"),CanonicalJson.bytes(mapper.valueToTree(
                Map.of("format",FORMAT,"origin","SYNTHETIC","files",inventory))));
        List<Path> paths;
        try(var walk=Files.walk(destination)) {paths=walk.filter(Files::isRegularFile).sorted(Comparator.comparing(p->relative(destination,p))).toList();}
        StringBuilder sums=new StringBuilder();
        for(Path path:paths) sums.append(CanonicalJson.sha256(Files.readAllBytes(path))).append("  ").append(relative(destination,path)).append('\n');
        ResearchCollectorRoot.writeNew(destination.resolve("DRAFT-SHA256SUMS.txt"),sums.toString().getBytes(StandardCharsets.UTF_8));
    }
    private static String relative(Path root,Path path) {return root.relativize(path).toString().replace('\\','/');}
    @Override public synchronized void close() throws IOException {
        terminal=true;
        try {if(commitFence!=null)commitFence.close();}
        finally {try {store.close();} finally {owned.close();}}
    }
}
