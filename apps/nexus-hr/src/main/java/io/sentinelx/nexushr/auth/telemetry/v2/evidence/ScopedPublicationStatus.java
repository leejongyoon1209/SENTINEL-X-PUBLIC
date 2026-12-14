package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import java.util.Map;
import java.util.UUID;

/** Operational drain projection over existing outbox counts; never completeness or broker truth. */
public interface ScopedPublicationStatus {
    String detailKey();
    Map<String,Object> forRun(UUID run);
    static Map<String,Object> counts(UUID run,long pending,long failed,long rejected,long published) {
        return Map.of("collectionRunId",run.toString(),"pending",pending,"failed",failed,"rejected",rejected,"published",published);
    }
}
