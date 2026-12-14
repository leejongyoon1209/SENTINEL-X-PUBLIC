package io.sentinelx.collector.telemetry;

import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.assertj.core.api.Assertions.*;
import io.sentinelx.research.localasof.LocalEvidenceJournal;

class LocalNativeEmissionTests {
    @TempDir Path temp;
    LocalEvidenceJournal.Binding binding() {
        return new LocalEvidenceJournal.Binding("COLLECTOR","90000000-0000-4000-8000-000000000001",
            "11111111-1111-4111-8111-111111111111","c".repeat(64),
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","writer","clock","nexus-hr",
            Map.of("SOURCE","s:e","ACTOR","a:e","ACCOUNT","a:e","INSTANCE","i:e"));
    }
    @Test void existing_output_collision_is_preserved_and_latched() throws Exception {
        var root=temp.resolve("facts");var j=new LocalEvidenceJournal(root,Clock.systemUTC(),binding(),10);
        Files.writeString(root.resolve("000001.json"),"PRESERVE",StandardOpenOption.CREATE_NEW);
        assertThatThrownBy(j::checkpoint).hasMessage("LOCAL_EVIDENCE_WRITE_FAILED");
        assertThat(Files.readString(root.resolve("000001.json"))).isEqualTo("PRESERVE");
        assertThat(j.available()).isFalse();assertThatThrownBy(j::seal).hasMessage("LOCAL_JOURNAL_UNAVAILABLE");
    }
    @Test void overflow_preserves_partial_no_resume_or_receipt_reuse() throws Exception {
        var root=temp.resolve("facts");var j=new LocalEvidenceJournal(root,Clock.systemUTC(),binding(),1);
        j.checkpoint();byte[] before=Files.readAllBytes(root.resolve("000001.json"));
        assertThatThrownBy(j::checkpoint).hasMessage("LOCAL_EVIDENCE_WRITE_FAILED");
        assertThat(Files.readAllBytes(root.resolve("000001.json"))).isEqualTo(before);
        assertThatThrownBy(()->new LocalEvidenceJournal(root,Clock.systemUTC(),binding(),1)).isInstanceOf(FileAlreadyExistsException.class);
    }
    @Test void mutation_before_seal_cannot_receive_successful_receipt() throws Exception {
        var root=temp.resolve("facts");var j=new LocalEvidenceJournal(root,Clock.systemUTC(),binding(),10);j.checkpoint();
        Files.writeString(root.resolve("000001.json"),"CORRUPT");
        assertThatThrownBy(j::seal).hasMessage("LOCAL_BYTES_CHANGED");assertThat(root.resolve("seal.json")).doesNotExist();
    }
    @Test void post_D_nanosecond_is_never_rounded_back_to_D() throws Exception {
        Instant d=Instant.parse("2026-09-01T10:02:00Z");var root=temp.resolve("facts");
        var j=new LocalEvidenceJournal(root,Clock.fixed(d.plusNanos(1),ZoneOffset.UTC),binding(),10);j.checkpoint();
        var n=new tools.jackson.databind.ObjectMapper().readTree(Files.readAllBytes(root.resolve("000001.json")));
        assertThat(Instant.parse(n.path("known_at").asText())).isEqualTo(d.plusNanos(1000));
    }
    @Test void seal_is_once_only_and_never_source_fence_or_broker_commit() throws Exception {
        var root=temp.resolve("facts");var j=new LocalEvidenceJournal(root,Clock.systemUTC(),binding(),10);j.checkpoint();j.seal();
        assertThatThrownBy(j::seal).hasMessage("LOCAL_JOURNAL_UNAVAILABLE");
        assertThat(Files.readString(root.resolve("seal.json"))).doesNotContain("drained","commit","external_fence");
    }
    @Test void original_poll_failure_preserved_even_when_evidence_also_fails() throws Exception {
        var root=temp.resolve("facts");var j=new LocalEvidenceJournal(root,Clock.systemUTC(),binding(),1);j.checkpoint();
        RuntimeException primary=new IllegalStateException("SYNTHETIC_POLL_FAILURE");
        @SuppressWarnings("unchecked") var original=(org.apache.kafka.clients.consumer.Consumer<String,byte[]>)
            java.lang.reflect.Proxy.newProxyInstance(org.apache.kafka.clients.consumer.Consumer.class.getClassLoader(),
            new Class<?>[]{org.apache.kafka.clients.consumer.Consumer.class},(p,m,a)->{throw primary;});
        var observed=LocalCollectorProbe.wrap(original,Clock.systemUTC(),j);
        assertThatThrownBy(()->observed.poll(Duration.ofMillis(1))).isSameAs(primary);
        assertThat(primary.getSuppressed()).hasSize(1);assertThat(j.available()).isFalse();
    }
}
