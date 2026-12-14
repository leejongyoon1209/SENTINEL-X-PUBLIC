package io.sentinelx.collector.telemetry;

import io.sentinelx.research.localasof.LocalEvidenceJournal;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.kafka.clients.consumer.*;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** Authored with the syntax repair; NOT_RUN until the Owner RAM/commit gate passes. */
class LocalCollectorProbeFailureTests {
    @TempDir Path temp;
    static final Instant NOW=Instant.parse("2026-11-09T00:00:00Z");
    static final Clock CLOCK=Clock.fixed(NOW,ZoneOffset.UTC);
    static final TopicPartition PARTITION=new TopicPartition("sentinel.telemetry.v2.auth",0);

    LocalEvidenceJournal journal() throws Exception {
        var binding=new LocalEvidenceJournal.Binding("COLLECTOR","90000000-0000-4000-8000-000000000001",
                "11111111-1111-4111-8111-111111111111","c".repeat(64),
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","writer","clock","nexus-hr",
                Map.of("SOURCE","s:e","ACTOR","a:e","ACCOUNT","a:e","INSTANCE","i:e"));
        return new LocalEvidenceJournal(temp.resolve("facts"),CLOCK,binding,32);
    }

    @SuppressWarnings("unchecked")
    Consumer<String,byte[]> consumer(Throwable failure,boolean assigned,ConsumerRecords<String,byte[]> records,
            AtomicInteger snapshots) {
        return (Consumer<String,byte[]>)Proxy.newProxyInstance(Consumer.class.getClassLoader(),
                new Class<?>[]{Consumer.class},(proxy,method,args)->switch(method.getName()) {
                    case "poll" -> {if(failure!=null)throw failure;yield records;}
                    case "assignment" -> {snapshots.incrementAndGet();yield assigned?Set.of(PARTITION):Set.of();}
                    case "endOffsets" -> Map.of(PARTITION,0L);
                    case "position" -> 0L;
                    case "groupMetadata" -> new ConsumerGroupMetadata("synthetic",1,"member",Optional.empty());
                    default -> throw new UnsupportedOperationException("SYNTHETIC_UNUSED_METHOD");
                });
    }

    @Test void successful_poll_returns_same_records_and_only_then_writes_poll_evidence() throws Exception {
        var facts=journal();var records=ConsumerRecords.<String,byte[]>empty();var snapshots=new AtomicInteger();
        var observed=LocalCollectorProbe.wrap(consumer(null,true,records,snapshots),CLOCK,facts);
        assertThat(observed.poll(Duration.ofMillis(1))).isSameAs(records);
        assertThat(snapshots).hasValue(1);
        var row=new tools.jackson.databind.ObjectMapper().readTree(Files.readAllBytes(temp.resolve("facts/000001.json")));
        assertThat(row.path("kind").asText()).isEqualTo("POLL");
        assertThat(facts.available()).isTrue();
    }

    @Test void native_failure_rethrows_same_cause_writes_all_interruptions_and_skips_returned() throws Exception {
        var facts=journal();var primary=new IllegalStateException("SYNTHETIC_NATIVE_FAILURE");var snapshots=new AtomicInteger();
        var observed=LocalCollectorProbe.wrap(consumer(primary,true,ConsumerRecords.empty(),snapshots),CLOCK,facts);
        assertThatThrownBy(()->observed.poll(Duration.ofMillis(1))).isSameAs(primary);
        assertThat(snapshots).hasValue(0);
        try(var files=Files.list(temp.resolve("facts"))) {
            var rows=files.sorted().toList();assertThat(rows).hasSize(TelemetrySource.values().length);
            for(var path:rows)assertThat(new tools.jackson.databind.ObjectMapper().readTree(Files.readAllBytes(path))
                    .path("kind").asText()).isEqualTo("INTERRUPTED");
        }
        assertThat(primary.getSuppressed()).isEmpty();
    }

    @Test void b2_and_evidence_secondary_failures_are_suppressed_on_original_native_cause() throws Exception {
        var facts=journal();var primary=new IllegalStateException("SYNTHETIC_NATIVE_FAILURE");
        var secondary=new IllegalStateException("SYNTHETIC_B2_FAILURE");var b2=mock(PerPollB2.class);
        when(b2.begin(anyString(),anyString(),anyMap())).thenReturn(NOW);
        doThrow(secondary).when(b2).interrupted("POLL_FAILED");
        facts.fail(); // Native failure is primary even if the interruption journal is already unavailable.
        var observed=LocalCollectorProbe.wrap(consumer(primary,true,ConsumerRecords.empty(),new AtomicInteger()),CLOCK,facts,b2);
        assertThatThrownBy(()->observed.poll(Duration.ofMillis(1))).isSameAs(primary);
        assertThat(primary.getSuppressed()).hasSize(2);assertThat(primary.getSuppressed()[0]).isSameAs(secondary);
        assertThat(primary.getSuppressed()[1]).hasMessage("LOCAL_JOURNAL_UNAVAILABLE");
        verify(b2).interrupted("POLL_FAILED");
    }

    @Test void native_error_is_not_replaced_with_reflection_wrapper() throws Exception {
        var facts=journal();var primary=new AssertionError("SYNTHETIC_NATIVE_ERROR");
        var observed=LocalCollectorProbe.wrap(consumer(primary,true,ConsumerRecords.empty(),new AtomicInteger()),CLOCK,facts);
        assertThatThrownBy(()->observed.poll(Duration.ofMillis(1))).isSameAs(primary);
    }

    @Test void successful_native_poll_still_rejects_invalid_post_poll_assignment() throws Exception {
        var facts=journal();var snapshots=new AtomicInteger();
        var observed=LocalCollectorProbe.wrap(consumer(null,false,ConsumerRecords.empty(),snapshots),CLOCK,facts);
        assertThatThrownBy(()->observed.poll(Duration.ofMillis(1)))
                .isInstanceOf(CollectionIntegrityException.class).hasMessage("LOCAL_POLL_UNASSIGNED");
        assertThat(snapshots).hasValue(1);assertThat(facts.available()).isFalse();
    }
}
