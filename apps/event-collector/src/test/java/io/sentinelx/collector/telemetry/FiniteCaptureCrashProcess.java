package io.sentinelx.collector.telemetry;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.kafka.clients.consumer.MockConsumer;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;

/** Synthetic child: exits after native promotion, before registry/disposition completion. */
public final class FiniteCaptureCrashProcess {
    private FiniteCaptureCrashProcess() {}
    public static void main(String[] args) throws Exception {
        var f=new FiniteCaptureTests();f.temp=Path.of(args[0]);
        var raw=new MockConsumer<byte[],byte[]>(OffsetResetStrategy.NONE);
        raw.updateBeginningOffsets(Map.of(FiniteCaptureTests.TP,0L));raw.updateEndOffsets(Map.of(FiniteCaptureTests.TP,1L));
        raw.schedulePollTask(()->raw.addRecord(f.record(0)));
        new FiniteCaptureDriver(f.clock,System::nanoTime,stage->{
            if(stage.equals("NATIVE_AFTER_PROMOTION")) {
                System.out.println("CAPTURE_CHILD_PENDING_PID="+ProcessHandle.current().pid());
                System.out.flush();Runtime.getRuntime().halt(17);
            }
        }).capture(f.scope(1),f.authority(),(s,p,budget)->KafkaCaptureInput.wrap(raw,Duration.ofMillis(100)),new AtomicBoolean());
        throw new AssertionError("synthetic halt boundary not reached");
    }
}
