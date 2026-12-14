package io.sentinelx.collector.telemetry;

import io.sentinelx.research.localasof.LocalEvidenceJournal;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.apache.kafka.clients.consumer.*;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.assertj.core.api.Assertions.*;

class PerPollB2Tests {
    @TempDir Path temp;
    static final TopicPartition P=new TopicPartition("sentinel.telemetry.v2.auth",0);
    static class Tick extends Clock {
        Instant at=TelemetryTestSupport.INGEST;
        boolean step;
        public Instant instant(){Instant now=at;if(step)at=at.plusNanos(1000);return now;}public ZoneId getZone(){return ZoneOffset.UTC;}
        public Clock withZone(ZoneId z){return this;}
    }
    class Harness {
        Tick clock=new Tick();LocalEvidenceJournal journal;PerPollB2 b2;CollectorDeliveryLedger router;
        Consumer<String,byte[]> consumer;
        Set<TopicPartition> assigned=Set.of(P);long position=10, end=10;int generation=1;
        boolean pollFailure, commitFailure, snapshotFailure, reassign;
        ConsumerRecords<String,byte[]> next=new ConsumerRecords<>(Map.of());
        Harness() throws Exception {
            var binding=new LocalEvidenceJournal.Binding("COLLECTOR",TelemetryTestSupport.RUN_ID.toString(),
                    "11111111-1111-4111-8111-111111111111","c".repeat(64),"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                    "collector","clock","nexus-hr",Map.of("SOURCE","source-v2:run-epoch-001","ACTOR","actor-v2:run-epoch-001",
                    "ACCOUNT","account-v2:run-epoch-001","INSTANCE","instance-v2:run-epoch-001"));
            journal=new LocalEvidenceJournal(temp.resolve("facts"),clock,binding,4096);
            b2=new PerPollB2(TelemetryTestSupport.spec(),new PerPollB2.Binding(TelemetryTestSupport.RUN_ID,
                    UUID.fromString(binding.tenant()),"a".repeat(64),binding.scope(),Set.of(
                    new CollectorDeliveryLedger.Partition(P.topic(),0),new CollectorDeliveryLedger.Partition(P.topic(),1))),
                    temp.resolve("native"),clock,journal);router=CollectorDeliveryLedger.perPoll(b2);
            consumer=LocalCollectorProbe.wrap(mock(),clock,journal,b2);
        }
        @SuppressWarnings("unchecked") Consumer<String,byte[]> mock(){return (Consumer<String,byte[]>)java.lang.reflect.Proxy.newProxyInstance(
                Consumer.class.getClassLoader(),new Class<?>[]{Consumer.class},(p,m,a)->switch(m.getName()){
                    case "assignment" -> assigned;
                    case "position" -> position;
                    case "groupMetadata" -> new ConsumerGroupMetadata("synthetic",generation,"member",Optional.empty());
                    case "endOffsets" -> {if(snapshotFailure)throw new IllegalStateException("SNAPSHOT_FAILURE");
                        Map<TopicPartition,Long> ends=new HashMap<>();for(var part:assigned)ends.put(part,end);yield ends;}
                    case "poll" -> {if(pollFailure)throw new IllegalStateException("ORIGINAL_POLL_FAILURE");
                        if(reassign)generation++;position=end;yield next;}
                    case "commitSync" -> {if(commitFailure)throw new IllegalStateException("ORIGINAL_COMMIT_FAILURE");yield null;}
                    case "close" -> null;
                    default -> throw new AssertionError("UNEXPECTED_METHOD");});}
        void poll(){consumer.poll(Duration.ofMillis(1));}
        ConsumerRecord<String,byte[]> record(long offset){
            var r=new ConsumerRecord<String,byte[]>(P.topic(),0,offset,"synthetic",TelemetryTestSupport.fixture("auth.valid.json"));
            r.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,TelemetryTestSupport.RUN_ID.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));return r;
        }
        void batch(long... offsets){var list=new ArrayList<ConsumerRecord<String,byte[]>>();for(long o:offsets)list.add(record(o));
            next=new ConsumerRecords<>(Map.of(P,list));end=offsets.length==0?position:offsets[offsets.length-1]+1;}
        long phase(String phase) throws Exception {
            try(var files=Files.list(temp.resolve("facts"))){return files.filter(p->p.toString().endsWith(".json")).map(p->{try{
                return TelemetryTestSupport.MAPPER.readTree(Files.readAllBytes(p));}catch(Exception e){throw new RuntimeException(e);}})
                .filter(n->n.path("kind").asText().equals("POLL_B2")&&n.path("data").path("phase").asText().equals(phase)).count();}
        }
    }
    @Test void empty_poll_closes_only_zero_width_range_not_empty_source_or_commit() throws Exception {
        var h=new Harness();h.poll();h.consumer.close();h.b2.assertComplete();h.journal.seal();
        assertThat(h.phase("CLOSED")).isEqualTo(1);
        String all;try(var fs=Files.list(temp.resolve("facts"))){all=fs.map(p->{try{return Files.readString(p);}catch(Exception e){throw new RuntimeException(e);}}).reduce("",String::concat);}
        assertThat(all).doesNotContain("OBSERVED_EMPTY","BROKER_COMMIT_SNAPSHOT","SAMPLER");
        assertThat(all).contains("UNVERIFIED");
    }
    @Test void incomplete_delivery_prevents_closure_and_seal() throws Exception {
        var h=new Harness();h.batch(10);h.poll();h.router.observe(h.record(10),TelemetryTestSupport.RUN_ID);
        assertThatThrownBy(h.consumer::close).hasMessage("C1_LEDGER_INCOMPLETE");
        assertThat(h.phase("CLOSED")).isZero();assertThatThrownBy(h.journal::seal).hasMessage("LOCAL_JOURNAL_UNAVAILABLE");
    }
    @Test void poll_return_without_listener_processing_never_closes() throws Exception {
        var h=new Harness();h.batch(10);h.poll();assertThatThrownBy(h::poll).hasMessage("C1_LEDGER_INCOMPLETE");
    }
    @Test void gap_is_not_filled_from_end_offsets() throws Exception {
        var h=new Harness();h.batch(10,12);assertThatThrownBy(h::poll).hasMessage("LOCAL_B2_OFFSET_GAP");
        assertThat(h.phase("CLOSED")).isZero();
    }
    @Test void duplicate_in_poll_is_distinct_from_missing_offset() throws Exception {
        var h=new Harness();h.batch(10,10);assertThatThrownBy(h::poll).hasMessage("LOCAL_B2_DUPLICATE_OFFSET");
    }
    @Test void advancing_empty_position_is_unaccounted_not_empty() throws Exception {
        var h=new Harness();h.end=12;assertThatThrownBy(h::poll).hasMessage("LOCAL_B2_UNACCOUNTED_POSITION");
    }
    @Test void rebalance_during_poll_invalidates_generation() throws Exception {
        var h=new Harness();h.reassign=true;assertThatThrownBy(h::poll).hasMessage("LOCAL_B2_OWNERSHIP_CHANGED");
    }
    @Test void generation_change_between_polls_invalidates_prior_custody() throws Exception {
        var h=new Harness();h.poll();h.generation++;assertThatThrownBy(h::poll).hasMessage("LOCAL_B2_OWNERSHIP_CHANGED");
        assertThat(h.journal.available()).isFalse();
    }
    @Test void competing_consumer_rejected_without_duplicate_delivery() throws Exception {
        var h=new Harness();h.poll();var second=LocalCollectorProbe.wrap(h.mock(),h.clock,h.journal,h.b2);
        assertThatThrownBy(()->second.poll(Duration.ofMillis(1))).hasMessage("LOCAL_B2_COMPETING_OWNER");
    }
    @Test void replay_across_poll_is_cursor_change_not_fresh_range() throws Exception {
        var h=new Harness();h.poll();h.position=9;h.end=9;assertThatThrownBy(h::poll).hasMessage("LOCAL_B2_CURSOR_CHANGED");
    }
    @Test void poll_failure_preserves_primary_and_started_partial() throws Exception {
        var h=new Harness();h.pollFailure=true;assertThatThrownBy(h::poll).hasMessage("ORIGINAL_POLL_FAILURE");
        assertThat(h.phase("STARTED")).isEqualTo(1);assertThat(h.phase("CLOSED")).isZero();
        assertThatThrownBy(h.journal::seal).hasMessage("LOCAL_JOURNAL_UNAVAILABLE");
    }
    @Test void post_poll_snapshot_failure_cannot_create_finite_scope() throws Exception {
        var h=new Harness();h.snapshotFailure=true;assertThatThrownBy(h::poll).hasMessage("SNAPSHOT_FAILURE");
        assertThat(h.phase("RETURNED")).isZero();
    }
    @Test void commit_failure_is_separate_even_after_empty_closure() throws Exception {
        var h=new Harness();h.poll();h.poll();assertThat(h.phase("CLOSED")).isEqualTo(1);
        h.consumer.commitSync();assertThat(h.phase("CLOSED")).isEqualTo(1);
        h.commitFailure=true;assertThatThrownBy(()->h.consumer.commitSync()).hasMessage("ORIGINAL_COMMIT_FAILURE");
        assertThat(h.journal.available()).isFalse();assertThat(h.phase("CLOSED")).isEqualTo(1);
    }
    @Test void unassigned_bootstrap_is_not_silently_admitted() throws Exception {
        var h=new Harness();h.assigned=Set.of();assertThatThrownBy(h::poll).hasMessage("LOCAL_B2_UNASSIGNED");
    }
    @Test void child_roots_and_existing_run_are_never_resumed() throws Exception {
        var h=new Harness();h.poll();h.consumer.close();
        assertThatThrownBy(()->new Harness()).isInstanceOf(FileAlreadyExistsException.class);
    }
    @Test void delivery_outside_poll_rejected() throws Exception {
        var h=new Harness();assertThatThrownBy(()->h.router.observe(h.record(10),TelemetryTestSupport.RUN_ID)).hasMessage("LOCAL_B2_NO_ACTIVE_POLL");
    }
    @Test void absent_closure_remains_unfinished_even_for_empty_poll() throws Exception {
        var h=new Harness();h.poll();assertThatThrownBy(h.b2::assertComplete).hasMessage("LOCAL_B2_INCOMPLETE_POLL");
    }
    @Test void original_native_budget_is_shared_between_children() throws Exception {
        var h=new Harness();var f=PerPollB2.class.getDeclaredField("rows");f.setAccessible(true);
        ((java.util.concurrent.atomic.AtomicInteger)f.get(h.b2)).set(4095);h.poll();
        assertThatThrownBy(h::poll).hasMessage("LOCAL_B2_NATIVE_ROW_LIMIT");assertThat(h.b2.available()).isFalse();
    }
    @Test void original_delivery_budget_is_not_reset_by_empty_poll() throws Exception {
        var h=new Harness();h.batch(10);h.poll();var f=PerPollB2.class.getDeclaredField("deliveries");f.setAccessible(true);
        ((java.util.concurrent.atomic.AtomicInteger)f.get(h.b2)).set(1024);
        assertThatThrownBy(()->h.router.observe(h.record(10),TelemetryTestSupport.RUN_ID)).hasMessage("LOCAL_B2_DELIVERY_LIMIT");
    }
    @Test void offsets_are_checked_separately_per_partition() throws Exception {
        var h=new Harness();var q=new TopicPartition(P.topic(),1);String id=UUID.randomUUID().toString();
        h.b2.begin(id,"d".repeat(64),Map.of(P,10L,q,20L));
        var r=new ConsumerRecord<String,byte[]>(q.topic(),q.partition(),22,"synthetic",new byte[]{1});
        assertThatThrownBy(()->h.b2.returned(id,"d".repeat(64),Map.of(P,11L,q,23L),
                new ConsumerRecords<>(Map.of(P,List.of(h.record(10)),q,List.of(r))))).hasMessage("LOCAL_B2_OFFSET_GAP");
    }
    @Test void advancing_clock_uses_one_actual_poll_start_marker() throws Exception {
        var h=new Harness();h.clock.step=true;h.poll();h.consumer.close();
        String start=null,poll=null;
        try(var files=Files.list(temp.resolve("facts"))) {
            for(var p:files.sorted().toList()) {
                var n=TelemetryTestSupport.MAPPER.readTree(Files.readAllBytes(p));
                if(n.path("kind").asText().equals("POLL_B2")&&n.path("data").path("phase").asText().equals("STARTED"))start=n.path("data").path("started_at").asText();
                if(n.path("kind").asText().equals("POLL"))poll=n.path("data").path("started_at").asText();
            }
        }
        assertThat(start).isNotNull().isEqualTo(poll);
    }
    @Test void assignment_loss_without_generation_change_is_rejected() throws Exception {
        var h=new Harness();h.assigned=Set.of(P,new TopicPartition(P.topic(),1));h.poll();h.assigned=Set.of(P);
        assertThatThrownBy(h::poll).hasMessage("LOCAL_B2_ASSIGNMENT_CHANGED");
    }
    @Test void actual_processing_failure_cannot_close_a_poll() throws Exception {
        var h=new Harness();h.batch(10);h.poll();var d=h.router.observe(h.record(10),TelemetryTestSupport.RUN_ID);
        d.storeIntent();d.failed();assertThatThrownBy(h.consumer::close).hasMessage("C1_LEDGER_INCOMPLETE");
        assertThat(h.phase("CLOSED")).isZero();
    }
    @Test void collector_epoch_mismatch_requires_new_binding_not_resume() throws Exception {
        var h=new Harness();var b=h.journal.binding();var epochs=new TreeMap<>(b.epochs());epochs.put("SOURCE","source-v2:changed-epoch");
        var changed=new LocalEvidenceJournal(temp.resolve("changed-facts"),h.clock,new LocalEvidenceJournal.Binding(
                b.role(),b.runId(),b.tenant(),b.scope(),b.boot(),b.writer(),b.clock(),b.service(),epochs),4096);
        assertThatThrownBy(()->new PerPollB2(TelemetryTestSupport.spec(),new PerPollB2.Binding(TelemetryTestSupport.RUN_ID,
                UUID.fromString(b.tenant()),"a".repeat(64),b.scope(),Set.of(new CollectorDeliveryLedger.Partition(P.topic(),0))),
                temp.resolve("changed-native"),h.clock,changed)).hasMessage("LOCAL_B2_EPOCH_BINDING");
        assertThat(temp.resolve("changed-native")).doesNotExist();
    }
}
