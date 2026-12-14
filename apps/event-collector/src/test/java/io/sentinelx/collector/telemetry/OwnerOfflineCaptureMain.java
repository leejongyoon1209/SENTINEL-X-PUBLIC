package io.sentinelx.collector.telemetry;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.kafka.clients.consumer.*;
import org.apache.kafka.common.TopicPartition;

/** TEST JAR ONLY. Replaces Kafka transport with already-created SYNTHETIC records.
 * Actual READY gate, owner Ed25519 provider, guarded driver/native seal are unchanged.
 * Never installed/selected by the production CLI or its component allowlist.
 */
public final class OwnerOfflineCaptureMain {
    private OwnerOfflineCaptureMain() {}
    public static void main(String[] args) throws Exception {
        if(args.length!=2||!args[0].equals("--scope"))throw new IllegalArgumentException();
        var mapper=FiniteCaptureScope.mapper();Path path=Path.of(args[1]);
        byte[] original=LocalOwnerReadyGate.read(path,65536);
        var scope=mapper.readValue(original,FiniteCaptureScope.class);
        for(String name:List.of("FiniteCaptureDriver","TelemetryCollectorCore","DurableCollectionStore","CanonicalJson","SourceSchema"))
            Class.forName("io.sentinelx.collector.telemetry."+name);
        java.security.Signature.getInstance("Ed25519");
        LocalOwnerReadyGate.await("DRIVER",scope.digest());
        if(!Arrays.equals(original,LocalOwnerReadyGate.read(path,65536)))throw new IllegalArgumentException();
        var consumer=new MockConsumer<byte[],byte[]>(OffsetResetStrategy.NONE);
        var records=new ArrayList<ConsumerRecord<byte[],byte[]>>();
        var beginnings=new HashMap<TopicPartition,Long>();var ends=new HashMap<TopicPartition,Long>();
        for(var range:scope.ranges()) {
            beginnings.put(range.key(),range.start());ends.put(range.key(),range.endExclusive());
            String source=range.topic().substring("sentinel.telemetry.v2.".length());
            String wire=System.getProperty("sentinel.offline.originals");
            if(wire==null)throw new IllegalArgumentException("SYNTHETIC_ORIGINALS_REQUIRED");
            byte[] wireBytes=LocalOwnerFixtureConnection.local(Path.of(wire).resolve(source+".json"));
            for(long offset=range.start();offset<range.endExclusive();offset++) {
                byte[] key=(scope.service()==null?scope.tenantId():scope.service().serviceId()+":"+scope.service().instanceId())
                        .getBytes(StandardCharsets.UTF_8);
                var record=new ConsumerRecord<byte[],byte[]>(range.topic(),range.partition(),offset,key,wireBytes);
                record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,scope.runId().getBytes(StandardCharsets.US_ASCII));
                records.add(record);
            }
        }
        consumer.updateBeginningOffsets(beginnings);consumer.updateEndOffsets(ends);
        consumer.schedulePollTask(()->records.forEach(consumer::addRecord));
        long begun=System.nanoTime();
        var cpu=java.lang.management.ManagementFactory.getThreadMXBean();
        long cpuStart=cpu.isCurrentThreadCpuTimeSupported()?cpu.getCurrentThreadCpuTime():-1;
        var driver=new FiniteCaptureDriver(java.time.Clock.systemUTC(),System::nanoTime,stage->
            System.out.println("SYNTHETIC_STAGE="+stage+" elapsed_ns="+(System.nanoTime()-begun)
                +" cpu_ns="+(cpuStart<0?-1:cpu.getCurrentThreadCpuTime()-cpuStart)));
        var result=driver.capture(scope,new LocalOwnerCaptureAuthority(),
                (s,p,budget)->KafkaCaptureInput.wrap(consumer,Duration.ofMillis(s.closeMillis())),new AtomicBoolean());
        System.out.println("SYNTHETIC_TRANSPORT_ONLY "+result.classification()+" records="+result.received());
    }
}
