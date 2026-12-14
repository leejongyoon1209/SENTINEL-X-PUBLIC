package io.sentinelx.collector.telemetry;

import static io.sentinelx.collector.telemetry.TelemetryTestSupport.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.kafka.clients.consumer.*;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.kafka.core.DefaultKafkaConsumerFactory;
import org.springframework.kafka.listener.ContainerProperties;
import tools.jackson.databind.JsonNode;

/** Authored offline only. Does not construct KafkaConsumer, start a container or access a broker. */
class R2CollectorWiringTests {
    @TempDir Path temp;
    static final String AUTH="sentinel.telemetry.v2.auth";
    static final TopicPartition P=new TopicPartition(AUTH,0);
    static class TestClock extends Clock {
        volatile Instant at=INGEST;
        public Instant instant(){return at;}
        public ZoneId getZone(){return ZoneOffset.UTC;}
        public Clock withZone(ZoneId zone){return this;}
    }
    R2CollectorConfiguration.Properties properties() {return properties(0,null);}
    R2CollectorConfiguration.Properties properties(int segments,Duration httpPacing) {
        return new R2CollectorConfiguration.Properties(true,true,"d".repeat(64),temp.resolve("facts"),temp.resolve("native"),
                temp.resolve("initialization"),UUID.fromString("11111111-1111-4111-8111-111111111111"),"c".repeat(64),
                UUID.fromString("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),"collector","clock","nexus-hr",
                CollectionRunSpec.REQUIRED_TOPICS.stream().map(t->new CollectorDeliveryLedger.Partition(t,0)).toList(),
                Duration.ofSeconds(15),Duration.ofSeconds(10),INGEST.truncatedTo(java.time.temporal.ChronoUnit.MINUTES),
                false,segments,httpPacing);
    }
    R2CollectorRuntime runtime(TestClock clock) throws Exception {
        var time=new java.util.concurrent.atomic.AtomicLong();
        return new R2CollectorRuntime(spec(),properties(),clock,()->time.getAndAdd(TimeUnit.SECONDS.toNanos(10)));
    }
    final class Native {
        final Set<TopicPartition> partitions;
        final Map<TopicPartition,Long> cursors=new HashMap<>();
        final AtomicInteger polls=new AtomicInteger();
        final List<Duration> endOffsetTimeouts=new ArrayList<>();
        ConsumerRebalanceListener callback;
        Set<TopicPartition> assignment=Set.of();
        int generation=-1;
        boolean noCallback,badGeneration,nativeClosed,requireBootstrapTimeout;
        ConsumerRecords<String,byte[]> first=ConsumerRecords.empty();
        Runnable snapshot=()->{};
        Native(Set<String> topics) {partitions=topics.stream().map(t->new TopicPartition(t,0)).collect(java.util.stream.Collectors.toSet());
            for(var p:partitions)cursors.put(p,10L);}
        @SuppressWarnings("unchecked") Consumer<String,byte[]> consumer() {
            return (Consumer<String,byte[]>)java.lang.reflect.Proxy.newProxyInstance(Consumer.class.getClassLoader(),new Class<?>[]{Consumer.class},
                    (proxy,method,args)->switch(method.getName()) {
                        case "subscribe" -> {callback=(ConsumerRebalanceListener)args[1];yield null;}
                        case "assignment" -> assignment;
                        case "groupMetadata" -> new ConsumerGroupMetadata("synthetic",generation,"real-test-member",Optional.empty());
                        case "position" -> cursors.get(args[0]);
                        case "endOffsets" -> {
                            var timeout=(Duration)args[1];endOffsetTimeouts.add(timeout);
                            if(requireBootstrapTimeout&&endOffsetTimeouts.size()==1
                                    &&timeout.compareTo(Duration.ofSeconds(3))<0)
                                throw new org.apache.kafka.common.errors.TimeoutException("BOOTSTRAP_METADATA_DELAY");
                            snapshot.run();yield Map.copyOf(cursors);
                        }
                        case "poll" -> {
                            int number=polls.incrementAndGet();
                            if(number==1) {
                                if(!noCallback) {assignment=partitions;generation=badGeneration?-1:7;callback.onPartitionsAssigned(partitions);}
                                for(var record:first)cursors.put(new TopicPartition(record.topic(),record.partition()),record.offset()+1);
                                yield first;
                            }
                            yield ConsumerRecords.empty();
                        }
                        case "close" -> {nativeClosed=true;yield null;}
                        case "commitSync","unsubscribe" -> null;
                        default -> throw new AssertionError("UNEXPECTED_NATIVE_METHOD_"+method.getName());
                    });
        }
    }
    Consumer<String,byte[]> subscribed(Native nativeConsumer,R2CollectorRuntime runtime,Set<String> topics) {
        var consumer=LocalCollectorProbe.wrapR2(nativeConsumer.consumer(),runtime);
        consumer.subscribe(topics,new ConsumerRebalanceListener() {
            public void onPartitionsAssigned(Collection<TopicPartition> assigned) {}
            public void onPartitionsRevoked(Collection<TopicPartition> revoked) {}
        });return consumer;
    }
    List<JsonNode> facts() throws Exception {
        try(var files=Files.list(temp.resolve("facts"))) {
            var out=new ArrayList<JsonNode>();for(var p:files.filter(p->p.getFileName().toString().matches("[0-9]{6}\\.json")).sorted().toList())
                out.add(MAPPER.readTree(Files.readAllBytes(p)));return out;
        }
    }
    @Test void continuationWaitsForOwningThreadAndCarriesExactCursor() throws Exception {
        var clock=new TestClock();
        var runtime=new R2CollectorRuntime(spec(),properties(2,Duration.ofSeconds(1)),clock);
        assertThat(runtime.reservePoll("old")).isTrue();
        runtime.b2.begin("old","ownership",Map.of(P,10L));
        runtime.b2.returned("old","ownership",Map.of(P,10L),ConsumerRecords.empty());
        while(runtime.evidence.fitsAdditionalRows(27)) runtime.evidence.material("AUTH","x".repeat(10000));
        var worker=Executors.newSingleThreadExecutor();
        var entered=new CountDownLatch(1);
        try {
            var next=worker.submit(()-> {entered.countDown();return runtime.reservePoll("next");});
            assertThat(entered.await(2,TimeUnit.SECONDS)).isTrue();
            assertThatThrownBy(()->next.get(75,TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
            assertThat(temp.resolve("facts/segment-0001/segment.json")).doesNotExist();
            runtime.b2.finish("old");runtime.releasePoll("old");
            assertThat(next.get(10,TimeUnit.SECONDS)).isTrue();
            Path first=temp.resolve("facts/segment-0001");
            assertThat(first.resolve("facts/seal.json")).isRegularFile();
            assertThat(first.resolve("native/poll-000001/000001.json")).isRegularFile();
            assertThat(MAPPER.readTree(Files.readAllBytes(first.resolve("segment.json"))).get("final").asBoolean()).isFalse();
            runtime.releasePoll("next");
            assertThatThrownBy(()->runtime.b2.begin("old","ownership",Map.of(P,11L)))
                    .hasMessage("LOCAL_B2_CURSOR_CHANGED");
            assertThat(temp.resolve("facts/segment-0002/facts/seal.json")).doesNotExist();
        } finally {worker.shutdownNow();}
    }

    @Test void finalSegmentPinsTheExactPriorDescriptorAndSeal() throws Exception {
        var p=properties(2,Duration.ofSeconds(1));
        var journal=new io.sentinelx.research.localasof.LocalEvidenceJournal(p.evidenceRoot(),new TestClock(),
                new io.sentinelx.research.localasof.LocalEvidenceJournal.Binding("COLLECTOR",RUN_ID.toString(),
                        p.tenantId().toString(),p.scopeSha256(),p.bootId().toString(),p.writerId(),p.clockId(),p.service(),
                        Map.of("SOURCE","test:e","ACTOR","test:e","ACCOUNT","test:e","INSTANCE","test:e")),4,2);
        journal.checkpoint();journal.rotate();journal.checkpoint();
        assertThatThrownBy(journal::rotate).hasMessage("LOCAL_SEGMENT_ROTATION_UNAVAILABLE");
        journal.seal();
        var first=p.evidenceRoot().resolve("segment-0001/segment.json");
        var second=p.evidenceRoot().resolve("segment-0002");
        var descriptor=MAPPER.readTree(Files.readAllBytes(second.resolve("segment.json")));
        assertThat(descriptor.get("final").asBoolean()).isTrue();
        assertThat(descriptor.get("previous_sha256").asText()).isEqualTo(CanonicalJson.sha256(Files.readAllBytes(first)));
        assertThat(descriptor.get("facts").get("seal.json").asText()).isEqualTo(
                CanonicalJson.sha256(Files.readAllBytes(second.resolve("facts/seal.json"))));
        assertThat(p.evidenceRoot().resolve("segment-0003")).doesNotExist();
    }

    @Test void continuationOnlyShortensHttpPacingAndRequiresExplicitSegments() throws Exception {
        assertThatThrownBy(()->properties(0,Duration.ofSeconds(1))).hasMessage("R2_HTTP_MINIMUM_POLL_INTERVAL");
        assertThatThrownBy(()->properties(65,Duration.ofSeconds(1))).hasMessage("R2_CONTINUATION_SEGMENTS");
        var elapsed=new java.util.concurrent.atomic.AtomicLong(TimeUnit.SECONDS.toNanos(1));
        var runtime=new R2CollectorRuntime(spec(),properties(2,Duration.ofSeconds(1)),new TestClock(),elapsed::get);
        runtime.subscribe("http",R2CollectorRuntime.TOPOLOGY.get(1));
        runtime.subscribe("auth",R2CollectorRuntime.TOPOLOGY.get(0));
        assertThat(runtime.awaitPoll("http",true,0)).isTrue();
        var worker=Executors.newSingleThreadExecutor();
        try {
            var slower=worker.submit(()->runtime.awaitPoll("auth",true,0));
            assertThatThrownBy(()->slower.get(75,TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
            runtime.beginStop();
            assertThat(slower.get(2,TimeUnit.SECONDS)).isFalse();
        } finally {worker.shutdownNow();}
    }
    @Test void profile_and_explicit_enable_are_both_required_and_default_factory_does_not_start() throws Exception {
        new ApplicationContextRunner().withUserConfiguration(R2CollectorConfiguration.class)
                .withPropertyValues("sentinel.telemetry-v2.collector.r2-local-asof.enabled=true")
                .run(context->assertThat(context).doesNotHaveBean(R2CollectorRuntime.class));
        new ApplicationContextRunner().withInitializer(context->context.getEnvironment().setActiveProfiles("r2-local-asof"))
                .withUserConfiguration(R2CollectorConfiguration.class)
                .run(context->assertThat(context).doesNotHaveBean(R2CollectorRuntime.class));
        var runtime=runtime(new TestClock());
        var consumers=new DefaultKafkaConsumerFactory<String,byte[]>(Map.of("enable.auto.commit",false,"max.poll.records",1));
        var config=new R2CollectorConfiguration();
        var factory=config.r2KafkaListenerContainerFactory(consumers,runtime,properties());
        assertThat(consumers.getPostProcessors()).hasSize(1);
        assertThat(consumers.getConfigurationProperties()).containsEntry("group.protocol","classic");
        assertThat(config.r2CollectorDeliveryLedger(runtime)).isSameAs(runtime.router);
        for(var lane:R2CollectorRuntime.TOPOLOGY) {
            var container=factory.createContainer(lane.toArray(String[]::new)); // NEVER started.
            assertThat(container.isAutoStartup()).isFalse();assertThat(container.getConcurrency()).isEqualTo(1);
            assertThat(container.getContainerProperties().getAssignmentCommitOption()).isEqualTo(ContainerProperties.AssignmentCommitOption.NEVER);
            assertThat(container.getContainerProperties().getAckMode()).isEqualTo(ContainerProperties.AckMode.MANUAL_IMMEDIATE);
            CollectorLedgerContainerPolicy.requirePrepared(container.getContainerProperties(),
                    (CollectorLedgerContainerPolicy.GuardedErrorHandler)container.getCommonErrorHandler());
        }
    }
    @Test void all_five_owning_threads_must_close_initialization_before_any_evaluation_poll() throws Exception {
        var clock=new TestClock();var runtime=runtime(clock);var executor=Executors.newFixedThreadPool(5);
        var firstReturned=new CountDownLatch(5);var release=new ArrayList<CountDownLatch>();
        var evaluationReturned=new CountDownLatch(5);var allowClose=new CountDownLatch(1);
        var natives=new ArrayList<Native>();var futures=new ArrayList<Future<?>>();
        try {
            for(var lane:R2CollectorRuntime.TOPOLOGY) {
                var nativeConsumer=new Native(lane);nativeConsumer.requireBootstrapTimeout=true;natives.add(nativeConsumer);
                var consumer=subscribed(nativeConsumer,runtime,lane);var gate=new CountDownLatch(1);release.add(gate);
                futures.add(executor.submit(()-> {
                    assertThat(consumer.poll(Duration.ofMillis(1))).isSameAs(nativeConsumer.first);
                    firstReturned.countDown();
                    try {assertThat(gate.await(5,TimeUnit.SECONDS)).isTrue();}
                    catch(InterruptedException ex){Thread.currentThread().interrupt();throw new AssertionError(ex);}
                    consumer.poll(Duration.ofMillis(1));evaluationReturned.countDown();
                    try {assertThat(allowClose.await(5,TimeUnit.SECONDS)).isTrue();}
                    catch(InterruptedException ex){Thread.currentThread().interrupt();throw new AssertionError(ex);}
                    consumer.close();
                }));
            }
            assertThat(firstReturned.await(5,TimeUnit.SECONDS)).isTrue();
            for(int i=0;i<4;i++)release.get(i).countDown();
            for(int i=0;i<4;i++) {var future=futures.get(i);
                assertThatThrownBy(()->future.get(100,TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);}
            assertThat(natives).allSatisfy(n->assertThat(n.polls.get()).isEqualTo(1));
            release.get(4).countDown();
            assertThat(evaluationReturned.await(5,TimeUnit.SECONDS)).isTrue();
            clock.at=properties().pilotStart().plusSeconds(240);
            runtime.beginStop();allowClose.countDown();
            for(var f:futures)f.get(5,TimeUnit.SECONDS);
            assertThat(natives).allSatisfy(n->{
                assertThat(n.polls.get()).isEqualTo(2);assertThat(n.nativeClosed).isTrue();
                assertThat(n.endOffsetTimeouts).containsExactly(Duration.ofSeconds(3),Duration.ofMillis(500));
            });
            runtime.b2.assertComplete();
            var boundaries=facts().stream().filter(n->n.path("kind").asText().equals("POLL_B2")).toList();
            assertThat(boundaries.stream().filter(n->n.path("data").path("collection_phase").asText().equals("INITIALIZATION"))).hasSize(15);
            assertThat(boundaries.stream().filter(n->n.path("data").path("collection_phase").asText().equals("EVALUATION"))).hasSize(15);
            for(var frame:boundaries)if(frame.path("data").path("collection_phase").asText().equals("EVALUATION")) {
                var data=frame.path("data");assertThat(Instant.parse(data.path("started_at").asText()))
                        .isAfterOrEqualTo(Instant.parse(data.path("evaluation_activated_at").asText()));
            }
            runtime.sealAfterListenerStop();
            assertThat(temp.resolve("facts/seal.json")).exists();
        } finally {release.forEach(CountDownLatch::countDown);allowClose.countDown();executor.shutdownNow();assertThat(executor.awaitTermination(5,TimeUnit.SECONDS)).isTrue();}
    }
    @Test void first_returned_payload_offset_and_native_receipt_survive_delayed_real_listener_processing() throws Exception {
        var clock=new TestClock();clock.at=INGEST.plusNanos(1);Instant receipt=clock.at;
        var runtime=runtime(clock);var nativeConsumer=new Native(Set.of(AUTH));
        var observation=fixtureNode("auth.valid.json");
        ((tools.jackson.databind.node.ObjectNode)observation.path("correlation"))
                .put("tenant_id",properties().tenantId().toString());
        byte[] raw=(" \n"+MAPPER.writeValueAsString(observation)+" \n").getBytes(StandardCharsets.UTF_8);
        var record=new ConsumerRecord<String,byte[]>(AUTH,0,10,"key",raw);
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes(StandardCharsets.US_ASCII));
        nativeConsumer.first=new ConsumerRecords<>(Map.of(P,List.of(record)));
        nativeConsumer.snapshot=()->clock.at=receipt.plusSeconds(5);
        var consumer=subscribed(nativeConsumer,runtime,Set.of(AUTH));
        var returned=consumer.poll(Duration.ofMillis(1));assertThat(returned).isSameAs(nativeConsumer.first);
        assertThat(returned.iterator().next()).isSameAs(record);
        assertThat(Files.readAllBytes(temp.resolve("initialization/000001.bin"))).isEqualTo(raw);
        var retained=MAPPER.readTree(Files.readAllBytes(temp.resolve("initialization/000001.json")));
        assertThat(retained.path("offset").asLong()).isEqualTo(10);assertThat(retained.path("received_at").asText()).isEqualTo(receipt.toString());
        var root=temp.resolve("store");
        try(var store=new DurableCollectionStore(root,spec(),MAPPER)) {
            var core=new TelemetryCollectorCore(MAPPER,clock,spec(),store);runtime.attach(core);
            var offsets=new OffsetEvidenceStore(root,RUN_ID,MAPPER,store);var props=mock(AuthCollectorProperties.class);
            when(props.collectionRunId()).thenReturn(RUN_ID);var acknowledgments=new AtomicInteger();
            new KafkaAuthTelemetryListener(core,offsets,props,runtime.router).receive(record,acknowledgments::incrementAndGet);
            assertThat(acknowledgments.get()).isEqualTo(1);
            var canonicalRoot=root.resolve("runs").resolve(RUN_ID.toString()).resolve("canonical");
            try(var paths=Files.walk(canonicalRoot)) {
                var canonical=paths.filter(p->p.toString().endsWith(".jsonl")).toList();assertThat(canonical).hasSize(1);
                var stored=MAPPER.readTree(Files.readAllBytes(canonical.getFirst()));
                assertThat(stored.path("correlation").path("tenant_id").asText()).isEqualTo(properties().tenantId().toString());
                assertThat(stored.path("ingest_time").isTextual()).isTrue();
                assertThat(Instant.parse(stored.path("ingest_time").asText())).isEqualTo(INGEST.plusNanos(1000)).isBefore(clock.at);
            }
            try(var paths=Files.list(root.resolve("runs").resolve(RUN_ID.toString()).resolve("quarantine"))) {
                assertThat(paths.filter(p->p.toString().endsWith(".jsonl")).toList()).isEmpty();
            }
        }
        assertThat(facts()).noneSatisfy(n->assertThat(n.path("data").path("collection_phase").asText()).isEqualTo("EVALUATION"));
    }
    @Test void foreign_tenant_initialization_payload_is_preserved_but_never_promoted_to_canonical() throws Exception {
        var clock=new TestClock();clock.at=INGEST.plusNanos(1);Instant receipt=clock.at;
        var runtime=runtime(clock);var nativeConsumer=new Native(Set.of(AUTH));
        byte[] raw=fixture("auth.valid.json");
        assertThat(MAPPER.readTree(raw).path("correlation").path("tenant_id").asText())
                .isNotEqualTo(properties().tenantId().toString());
        var record=new ConsumerRecord<String,byte[]>(AUTH,0,10,"key",raw);
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes(StandardCharsets.US_ASCII));
        nativeConsumer.first=new ConsumerRecords<>(Map.of(P,List.of(record)));
        nativeConsumer.snapshot=()->clock.at=receipt.plusSeconds(5);
        var consumer=subscribed(nativeConsumer,runtime,Set.of(AUTH));
        assertThat(consumer.poll(Duration.ofMillis(1))).isSameAs(nativeConsumer.first);
        assertThat(Files.readAllBytes(temp.resolve("initialization/000001.bin"))).isEqualTo(raw);
        var root=temp.resolve("store");
        try(var store=new DurableCollectionStore(root,spec(),MAPPER)) {
            var core=new TelemetryCollectorCore(MAPPER,clock,spec(),store);runtime.attach(core);
            var offsets=new OffsetEvidenceStore(root,RUN_ID,MAPPER,store);var props=mock(AuthCollectorProperties.class);
            when(props.collectionRunId()).thenReturn(RUN_ID);var acknowledgments=new AtomicInteger();
            new KafkaAuthTelemetryListener(core,offsets,props,runtime.router).receive(record,acknowledgments::incrementAndGet);
            assertThat(acknowledgments.get()).isEqualTo(1);
            var runRoot=root.resolve("runs").resolve(RUN_ID.toString());
            try(var paths=Files.walk(runRoot.resolve("canonical"))) {
                assertThat(paths.filter(p->p.toString().endsWith(".jsonl")).toList()).isEmpty();
            }
            try(var paths=Files.list(runRoot.resolve("quarantine"))) {
                var entries=paths.filter(p->p.toString().endsWith(".jsonl")).toList();assertThat(entries).hasSize(1);
                var rejected=MAPPER.readTree(Files.readAllBytes(entries.getFirst()));
                assertThat(rejected.path("failure_category").asText()).isEqualTo("RESEARCH_TENANT_MISMATCH");
                assertThat(rejected.path("received_bytes_sha256").asText()).isEqualTo(CanonicalJson.sha256(raw));
                assertThat(rejected.path("offset").asLong()).isEqualTo(10);
                assertThat(Instant.parse(rejected.path("received_time").asText())).isEqualTo(INGEST.plusNanos(1000));
                assertThat(rejected.has("ingest_time")).isFalse();
            }
        }
        assertThat(facts()).noneSatisfy(n->assertThat(n.path("data").path("collection_phase").asText()).isEqualTo("EVALUATION"));
    }
    @Test void legacy_wrappers_still_refuse_unassigned_consumers() throws Exception {
        var runtime=runtime(new TestClock());
        @SuppressWarnings("unchecked") Consumer<String,byte[]> original=mock(Consumer.class);
        when(original.assignment()).thenReturn(Set.of());
        when(original.groupMetadata()).thenReturn(new ConsumerGroupMetadata("synthetic",7,"member",Optional.empty()));
        var finite=LocalCollectorProbe.wrap(original,runtime.clock,runtime.evidence,runtime.b2);
        assertThatThrownBy(()->finite.poll(Duration.ofMillis(1))).hasMessage("LOCAL_B2_UNASSIGNED");
        verify(original,never()).poll(any(Duration.class));
        var journal=new io.sentinelx.research.localasof.LocalEvidenceJournal(temp.resolve("legacy-facts"),runtime.clock,runtime.evidence.binding(),4096);
        when(original.poll(any(Duration.class))).thenReturn(ConsumerRecords.empty());
        var legacy=LocalCollectorProbe.wrap(original,runtime.clock,journal);
        assertThatThrownBy(()->legacy.poll(Duration.ofMillis(1))).hasMessage("LOCAL_POLL_UNASSIGNED");
    }
    @Test void legacy_finite_sidecars_keep_original_shape_without_r2_receipt_or_phase_fields() throws Exception {
        var runtime=runtime(new TestClock());
        @SuppressWarnings("unchecked") Consumer<String,byte[]> original=mock(Consumer.class);
        when(original.assignment()).thenReturn(Set.of(P));
        when(original.groupMetadata()).thenReturn(new ConsumerGroupMetadata("synthetic",7,"member",Optional.empty()));
        when(original.position(eq(P),any(Duration.class))).thenReturn(10L);
        when(original.endOffsets(anyCollection(),any(Duration.class))).thenReturn(Map.of(P,10L));
        when(original.poll(any(Duration.class))).thenReturn(ConsumerRecords.empty());
        var consumer=LocalCollectorProbe.wrap(original,runtime.clock,runtime.evidence,runtime.b2);
        consumer.poll(Duration.ofMillis(1));consumer.close();runtime.b2.assertComplete();
        var boundaries=facts().stream().filter(n->n.path("kind").asText().equals("POLL_B2")).toList();
        assertThat(boundaries).hasSize(3);
        assertThat(boundaries.stream().map(n->n.path("data").path("phase").asText()).toList())
                .containsExactly("STARTED","RETURNED","CLOSED");
        for(var frame:boundaries) {
            var data=frame.path("data");
            assertThat(data.has("received_at")).isFalse();assertThat(data.has("collection_phase")).isFalse();
            assertThat(data.has("evaluation_activated_at")).isFalse();assertThat(data.has("policy_sha256")).isFalse();
            assertThat(data.size()).isEqualTo(switch(data.path("phase").asText()) {
                case "STARTED" -> 8;case "RETURNED" -> 10;case "CLOSED" -> 11;default -> throw new AssertionError();
            });
        }
    }
    @Test void missing_callback_retains_returned_init_bytes_but_fails_closed() throws Exception {
        var runtime=runtime(new TestClock());var nativeConsumer=new Native(Set.of(AUTH));nativeConsumer.noCallback=true;
        byte[] raw=fixture("auth.valid.json");var record=new ConsumerRecord<String,byte[]>(AUTH,0,10,"key",raw);
        nativeConsumer.first=new ConsumerRecords<>(Map.of(P,List.of(record)));
        var consumer=subscribed(nativeConsumer,runtime,Set.of(AUTH));
        assertThatThrownBy(()->consumer.poll(Duration.ofMillis(1))).hasMessage("R2_MISSING_ASSIGNMENT_CALLBACK");
        assertThat(Files.readAllBytes(temp.resolve("initialization/000001.bin"))).isEqualTo(raw);
        assertThat(runtime.b2.available()).isFalse();assertThatThrownBy(runtime.evidence::seal).hasMessage("LOCAL_JOURNAL_UNAVAILABLE");
        assertThatThrownBy(consumer::close).hasMessage("R2_INITIALIZATION_CLOSED");assertThat(nativeConsumer.nativeClosed).isTrue();
    }
    @Test void pacingWaitsForTenMonotonicSecondsAndPreservesInterrupt() throws Exception {
        var time=new java.util.concurrent.atomic.AtomicLong();
        var entered=new CountDownLatch(1);
        var runtime=new R2CollectorRuntime(spec(),properties(),new TestClock(),()->{
            entered.countDown();return time.get();
        });
        try(var worker=Executors.newSingleThreadExecutor()) {
            var first=worker.submit(()->runtime.awaitPoll("pending",true,0));
            try {
                assertThat(entered.await(1,TimeUnit.SECONDS)).isTrue();
                synchronized(runtime){time.set(TimeUnit.SECONDS.toNanos(10)-1);runtime.notifyAll();}
                assertThatThrownBy(()->first.get(30,TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
                synchronized(runtime){time.incrementAndGet();runtime.notifyAll();}
                assertThat(first.get(1,TimeUnit.SECONDS)).isTrue();
            } finally { first.cancel(true); }
            assertThat(worker.submit(()->{
                Thread.currentThread().interrupt();
                try { runtime.awaitPoll("pending",true,time.get());throw new AssertionError("poll admitted"); }
                catch(CollectionIntegrityException e) {
                    return "R2_POLL_INTERVAL_INTERRUPTED".equals(e.getMessage())&&Thread.currentThread().isInterrupted();
                } finally {Thread.interrupted();}
            }).get(1,TimeUnit.SECONDS)).isTrue();
        }
    }

    @Test void liveReserveBlocksSealAndStopBlocksNewAdmission() throws Exception {
        var runtime=runtime(new TestClock());
        assertThat(runtime.reservePoll("pending")).isTrue();
        runtime.beginStop();
        assertThat(runtime.reservePoll("later")).isFalse();
        assertThatThrownBy(runtime.b2::assertComplete).hasMessage("LOCAL_B2_INCOMPLETE_POLL");
        assertThatThrownBy(runtime.evidence::seal).hasMessage("LOCAL_JOURNAL_UNAVAILABLE");
        assertThat(temp.resolve("facts/seal.json")).doesNotExist();
    }

    @Test void actualSerializedBytesAndRowLimitCountAgainstAdditionalReserve() throws Exception {
        var runtime=runtime(new TestClock());
        var binding=runtime.evidence.binding();
        var journal=new io.sentinelx.research.localasof.LocalEvidenceJournal(temp.resolve("size-facts"),runtime.clock,binding,4096);
        assertThat(journal.fitsAdditionalRows(512)).isTrue(); // Exactly 8 MiB of worst-case serialized rows.
        assertThat(journal.fitsAdditionalRows(513)).isFalse();
        journal.material("AUTH","x".repeat(1000));
        assertThat(journal.fitsAdditionalRows(512)).isFalse();
        assertThat(journal.fitsAdditionalRows(511)).isTrue();
        assertThatThrownBy(()->journal.material("AUTH","x".repeat(16384))).hasMessage("LOCAL_EVIDENCE_WRITE_FAILED");
        assertThatThrownBy(journal::seal).hasMessage("LOCAL_JOURNAL_UNAVAILABLE");

        var rows=new io.sentinelx.research.localasof.LocalEvidenceJournal(temp.resolve("row-facts"),runtime.clock,binding,1);
        assertThat(rows.fitsAdditionalRows(1)).isTrue();
        rows.checkpoint();
        assertThat(rows.fitsAdditionalRows(0)).isTrue();
        assertThat(rows.fitsAdditionalRows(1)).isFalse();
        assertThatThrownBy(rows::checkpoint).hasMessage("LOCAL_EVIDENCE_WRITE_FAILED");
    }

    @Test void absent_real_generation_is_never_replaced_with_a_synthetic_one() throws Exception {
        var runtime=runtime(new TestClock());var nativeConsumer=new Native(Set.of(AUTH));nativeConsumer.badGeneration=true;
        var consumer=subscribed(nativeConsumer,runtime,Set.of(AUTH));
        assertThatThrownBy(()->consumer.poll(Duration.ofMillis(1))).hasMessage("LOCAL_B2_UNASSIGNED_GENERATION");
        assertThat(runtime.b2.available()).isFalse();
        assertThat(facts()).noneSatisfy(n->assertThat(n.path("data").path("phase").asText()).isEqualTo("CLOSED"));
    }
}
