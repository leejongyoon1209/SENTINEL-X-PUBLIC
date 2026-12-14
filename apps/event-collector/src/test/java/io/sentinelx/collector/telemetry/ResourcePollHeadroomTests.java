package io.sentinelx.collector.telemetry;

import static io.sentinelx.collector.telemetry.TelemetryTestSupport.*;
import static org.assertj.core.api.Assertions.*;
import java.nio.file.Path;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Concrete monotonic pacing/stop logic only; no broker, context startup or network. */
class ResourcePollHeadroomTests {
    @TempDir Path temp;
    R2CollectorConfiguration.Properties properties(int segments,Duration http,Duration resource) {
        return new R2CollectorConfiguration.Properties(true,true,"d".repeat(64),temp.resolve("facts"),temp.resolve("native"),
                temp.resolve("initialization"),UUID.fromString("11111111-1111-4111-8111-111111111111"),"c".repeat(64),
                UUID.fromString("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),"collector","clock","nexus-hr",
                CollectionRunSpec.REQUIRED_TOPICS.stream().map(t->new CollectorDeliveryLedger.Partition(t,0)).toList(),
                Duration.ofSeconds(15),Duration.ofSeconds(10),INGEST.truncatedTo(java.time.temporal.ChronoUnit.MINUTES),
                false,segments,http,resource);
    }
    @Test void resourceIntervalDefaultsToTenAndOldConstructorRemainsCompatible() {
        var p=properties(0,null,null);
        var old=new R2CollectorConfiguration.Properties(p.enabled(),p.policyAccepted(),p.policySha256(),p.evidenceRoot(),
                p.nativeRoot(),p.initializationRoot(),p.tenantId(),p.scopeSha256(),p.bootId(),p.writerId(),p.clockId(),
                p.service(),p.partitions(),p.initializationTimeout(),p.minimumPollInterval(),p.pilotStart(),
                p.startListeners(),p.continuationSegments(),p.httpMinimumPollInterval());
        assertThat(old.systemResourceMinimumPollInterval()).isEqualTo(Duration.ofSeconds(10));
        assertThat(p.systemResourceMinimumPollInterval()).isEqualTo(old.systemResourceMinimumPollInterval());
    }
    @Test void resourceOneSecondRequiresContinuationAndOtherValuesAreRefused() {
        for(int segments:new int[]{0,1})assertThatThrownBy(()->properties(segments,null,Duration.ofSeconds(1)))
                .hasMessage("R2_SYSTEM_RESOURCE_MINIMUM_POLL_INTERVAL");
        for(var interval:List.of(Duration.ZERO,Duration.ofMillis(500),Duration.ofSeconds(2),Duration.ofSeconds(11)))
            assertThatThrownBy(()->properties(2,null,interval)).hasMessage("R2_SYSTEM_RESOURCE_MINIMUM_POLL_INTERVAL");
        assertThat(properties(2,null,Duration.ofSeconds(1)).systemResourceMinimumPollInterval()).isEqualTo(Duration.ofSeconds(1));
    }
    @Test void onlyExplicitResourceSubscriptionGetsShortIntervalAndStopUnblocksOthers() throws Exception {
        var time=new AtomicLong(TimeUnit.SECONDS.toNanos(1));
        var runtime=new R2CollectorRuntime(spec(),properties(2,null,Duration.ofSeconds(1)),Clock.systemUTC(),time::get);
        for(int i=0;i<R2CollectorRuntime.TOPOLOGY.size();i++)runtime.subscribe("role"+i,R2CollectorRuntime.TOPOLOGY.get(i));
        assertThat(runtime.awaitPoll("role4",true,0)).isTrue();
        var workers=Executors.newFixedThreadPool(4);var entered=new CountDownLatch(4);
        try {
            var waiting=new ArrayList<Future<Boolean>>();
            for(int i=0;i<4;i++){String id="role"+i;waiting.add(workers.submit(()->{entered.countDown();return runtime.awaitPoll(id,true,0);}));}
            assertThat(entered.await(2,TimeUnit.SECONDS)).isTrue();
            for(var future:waiting)assertThatThrownBy(()->future.get(40,TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
            runtime.beginStop();for(var future:waiting)assertThat(future.get(2,TimeUnit.SECONDS)).isFalse();
        }finally{runtime.beginStop();workers.shutdownNow();}
    }
    @Test void httpOptInDoesNotImplicitlyShortenResourceAndFirstPollRemainsImmediate() throws Exception {
        var time=new AtomicLong(TimeUnit.SECONDS.toNanos(1));
        var runtime=new R2CollectorRuntime(spec(),properties(2,Duration.ofSeconds(1),null),Clock.systemUTC(),time::get);
        runtime.subscribe("http",R2CollectorRuntime.TOPOLOGY.get(1));runtime.subscribe("resource",R2CollectorRuntime.TOPOLOGY.get(4));
        assertThat(runtime.awaitPoll("http",true,0)).isTrue();assertThat(runtime.awaitPoll("resource",false,0)).isTrue();
        var worker=Executors.newSingleThreadExecutor();
        try {
            var waiting=worker.submit(()->runtime.awaitPoll("resource",true,0));
            assertThatThrownBy(()->waiting.get(75,TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
            time.set(TimeUnit.SECONDS.toNanos(10));synchronized(runtime){runtime.notifyAll();}
            assertThat(waiting.get(2,TimeUnit.SECONDS)).isTrue();
        }finally{runtime.beginStop();worker.shutdownNow();}
    }
}
