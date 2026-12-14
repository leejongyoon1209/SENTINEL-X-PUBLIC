package io.sentinelx.collector.telemetry;

import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;

/** Test subprocess only; no Spring context, consumer, services or store opening. */
public final class C1RootClaimProcess {
    private C1RootClaimProcess() {}
    public static void main(String[] arguments) throws Exception {
        var spec=TelemetryTestSupport.spec();
        var scope=new CollectorDeliveryLedger.Scope(spec.runId(),UUID.fromString("11111111-1111-4111-8111-111111111111"),
                spec.schemaBundleSha256(),"c".repeat(64),Map.of(new CollectorDeliveryLedger.Partition("sentinel.telemetry.v2.auth",0),
                new CollectorDeliveryLedger.Interval(10,11)));
        try(var owned=ResearchCollectorRoot.claimOffline(Path.of(arguments[0]),spec,scope,"d".repeat(64))) {
            owned.requireOwned();System.out.println("CLAIMED "+ProcessHandle.current().pid());
        } catch(java.nio.file.FileAlreadyExistsException expected) {
            System.out.println("REFUSED "+ProcessHandle.current().pid());System.exit(17);
        }
    }
}
