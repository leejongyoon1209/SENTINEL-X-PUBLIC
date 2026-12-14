package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.ObjectMapper;

class OffsetEvidenceStoreTests {
    @TempDir Path temp;
    private final ObjectMapper mapper=new ObjectMapper();

    @Test void persistsDuplicateQuarantineConflictAndAckEvidenceAcrossRestart() throws Exception {
        UUID run=UUID.randomUUID(); OffsetEvidenceStore store=new OffsetEvidenceStore(temp,run,mapper);
        store.processed(new TransportMetadata("sentinel.telemetry.v2.auth",0,10L),result(IngestResult.Status.ACCEPTED));
        store.acknowledgementRequested("sentinel.telemetry.v2.auth",0,10L);
        store.processed(new TransportMetadata("sentinel.telemetry.v2.auth",0,10L),result(IngestResult.Status.DUPLICATE));
        store.processed(new TransportMetadata("sentinel.telemetry.v2.auth",0,11L),result(IngestResult.Status.QUARANTINED));
        new OffsetEvidenceStore(temp,run,mapper).processed(
                new TransportMetadata("sentinel.telemetry.v2.auth",0,12L),result(IngestResult.Status.CONFLICT));
        var json=mapper.readTree(Files.readAllBytes(temp.resolve("runs").resolve(run.toString()).resolve("offsets.json")));
        var p=json.path("partitions").get(0);
        assertThat(p.path("first_observed_offset").asLong()).isEqualTo(10);
        assertThat(p.path("last_processed_offset").asLong()).isEqualTo(12);
        assertThat(p.path("duplicate_deliveries").asLong()).isEqualTo(1);
        assertThat(p.path("quarantined_records").asLong()).isEqualTo(1);
        assertThat(p.path("conflicts").asLong()).isEqualTo(1);
    }

    @Test void refusesGapAndAckBeforeDurableProcessing() {
        UUID run=UUID.randomUUID(); OffsetEvidenceStore store=new OffsetEvidenceStore(temp,run,mapper);
        store.processed(new TransportMetadata("sentinel.telemetry.v2.auth",1,4L),result(IngestResult.Status.ACCEPTED));
        assertThatThrownBy(()->store.processed(new TransportMetadata("sentinel.telemetry.v2.auth",1,6L),result(IngestResult.Status.ACCEPTED)))
                .isInstanceOf(CollectionIntegrityException.class).hasMessageContaining("non-contiguous");
        assertThatThrownBy(()->store.acknowledgementRequested("sentinel.telemetry.v2.auth",1,6L))
                .isInstanceOf(CollectionIntegrityException.class).hasMessageContaining("ack before");
    }
    private IngestResult result(IngestResult.Status status){return new IngestResult(status,status.name(),temp.resolve("evidence"));}
}
