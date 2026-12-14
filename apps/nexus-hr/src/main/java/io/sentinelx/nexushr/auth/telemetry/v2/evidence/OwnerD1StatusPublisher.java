package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.util.*;
import org.springframework.scheduling.annotation.Scheduled;

/** Reuses the durable bounded writer for PRIVATE operational snapshots only.
 * No HTTP probe/telemetry, alternate canonical cadence or collection-completeness claim.
 */
public final class OwnerD1StatusPublisher {
    private final OwnerD1RuntimeProvider provider;
    private final List<ScopedPublicationStatus> sources;
    private final ProducerEvidenceJournal status;
    private final Clock clock;
    private final Path statusRoot;
    private boolean terminalWritten;
    public OwnerD1StatusPublisher(OwnerD1RuntimeProvider provider,List<ScopedPublicationStatus> sources,
            Path root,Clock clock,int limit) throws IOException {
        this.provider=provider;this.sources=List.copyOf(sources);this.clock=clock;
        var names=new HashSet<String>();sources.forEach(s->names.add(s.detailKey()));
        if(sources.size()!=5||!names.equals(Set.of("datasetV2AuthPublication","datasetV2HttpPublication",
                "datasetV2ApplicationPublication","datasetV2DatabasePublication","datasetV2SystemResourcePublication")))
            throw new IllegalArgumentException("D1_REQUIRED_SOURCE_UNAVAILABLE");
        statusRoot=root.resolve("status");status=new ProducerEvidenceJournal(statusRoot,limit);
    }
    @Scheduled(fixedDelay=1000)
    public synchronized void sample() {
        if(terminalWritten)return;
        var details=new TreeMap<String,Object>();boolean healthy=true;
        try(var ignored=io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetrySuppression.open()) {
            provider.revalidate();
            for(var source:sources) {
                var counters=source.forRun(provider.scope().runId());
                if(!counters.keySet().equals(Set.of("collectionRunId","pending","failed","rejected","published"))
                        ||!provider.scope().runId().toString().equals(counters.get("collectionRunId")))
                    throw new IllegalStateException("D1_STATUS_SCOPE");
                for(String key:List.of("pending","failed","rejected","published"))
                    if(!(counters.get(key) instanceof Long value)||value<0)throw new IllegalStateException("D1_STATUS_COUNTER");
                details.put(source.detailKey(),counters);
            }
            if(provider.producer().uncertain())throw new IllegalStateException("D1_SOURCE_UNAVAILABLE");
        } catch(IOException|RuntimeException failure) {healthy=false;provider.close();}
        var authority=provider.status();
        boolean written=status.append(Map.of("schema_version","f1-owner-runtime-status-v1","at",clock.instant().toString(),
                "sourceAuthority",authority,"healthy",healthy,"publication",details,
                "completeness","NOT_PROVABLE","custody","LOCAL_OWNER_ONLY"));
        if(!written)provider.close();
        if(written)try {
            String name=String.format(java.util.Locale.ROOT,"%06d",status.recordCount());
            String pin=java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(java.nio.file.Files.readAllBytes(statusRoot.resolve(name+".json"))));
            Path pending=statusRoot.resolve(name+".pending");
            try(var file=java.nio.channels.FileChannel.open(pending,java.nio.file.StandardOpenOption.CREATE_NEW,
                    java.nio.file.StandardOpenOption.WRITE)) {
                var bytes=java.nio.ByteBuffer.wrap((pin+"\n").getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                while(bytes.hasRemaining())file.write(bytes);file.force(true);
            }
            // CREATE_NEW hard-link publication cannot overwrite an old ready marker.
            // Retain the pending witness; no evidence deletion or mutable latest file.
            java.nio.file.Files.createLink(statusRoot.resolve(name+".ready"),pending);
        } catch(IOException|java.security.GeneralSecurityException failure) {provider.close();}
        if(Boolean.TRUE.equals(authority.get("closed")))terminalWritten=true;
    }
}
