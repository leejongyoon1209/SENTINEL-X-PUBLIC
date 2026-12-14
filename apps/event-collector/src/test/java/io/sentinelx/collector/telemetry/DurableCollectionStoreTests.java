package io.sentinelx.collector.telemetry;

import static io.sentinelx.collector.telemetry.TelemetryTestSupport.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.node.ObjectNode;

class DurableCollectionStoreTests {
    @TempDir Path temp;

    @Test
    void firstAcceptDuplicateAndRestartPreserveOneImmutableCanonicalRecord() throws IOException {
        DurableCollectionStore store = new DurableCollectionStore(temp, spec(), MAPPER);
        CanonicalTelemetryEvent event = canonical("auth.valid.json");
        IngestResult accepted = store.accept(event);
        byte[] before = Files.readAllBytes(accepted.evidencePath());
        assertThat(store.accept(event).status()).isEqualTo(IngestResult.Status.DUPLICATE);
        assertThat(store.acceptedCount()).isEqualTo(1);
        assertThat(store.duplicateCount()).isEqualTo(1);
        assertThat(Files.readAllBytes(accepted.evidencePath())).isEqualTo(before);
        store.close();

        DurableCollectionStore restarted = new DurableCollectionStore(temp, spec(), MAPPER);
        assertThat(restarted.accept(event).status()).isEqualTo(IngestResult.Status.DUPLICATE);
        assertThat(restarted.duplicateCount()).isEqualTo(2);
        assertThat(canonicalFiles(restarted.runRoot())).hasSize(1);
    }

    @Test
    void foreignRunTransportIsDurableNonFatalAndCurrentRunCanContinue() throws IOException {
        DurableCollectionStore store = new DurableCollectionStore(temp, spec(), MAPPER);
        TransportMetadata foreign = new TransportMetadata("sentinel.telemetry.v2.database", 0, 7L);
        IngestResult isolated = store.isolateForeignTransport(TelemetrySource.DATABASE, null, INGEST,
                foreign, "foreign-payload".getBytes(StandardCharsets.UTF_8));
        assertThat(isolated.status()).isEqualTo(IngestResult.Status.QUARANTINED);
        assertThat(isolated.code()).isEqualTo("FOREIGN_COLLECTION_RUN");
        assertThat(store.isolateForeignTransport(TelemetrySource.DATABASE, null, INGEST,
                foreign, "foreign-payload".getBytes(StandardCharsets.UTF_8)).evidencePath())
                .isEqualTo(isolated.evidencePath());
        assertThat(store.status()).isEqualTo("COLLECTING");
        assertThat(store.accept(canonical("auth.valid.json")).status()).isEqualTo(IngestResult.Status.ACCEPTED);
        assertThat(store.quarantineCount()).isEqualTo(1);
        store.close();

        DurableCollectionStore restarted = new DurableCollectionStore(temp, spec(), MAPPER);
        assertThat(restarted.status()).isEqualTo("COLLECTING");
        assertThat(restarted.acceptedCount()).isEqualTo(1);
        assertThat(Files.readString(isolated.evidencePath())).doesNotContain("foreign-payload");
    }

    @Test
    void sameUuidAcrossDifferentSourcesUsesTypedIdentity() {
        DurableCollectionStore store = new DurableCollectionStore(temp, spec(), MAPPER);
        CanonicalTelemetryEvent auth = canonical("auth.valid.json");
        ObjectNode database = fixtureNode("database.valid.json");
        database.put("event_id", auth.eventId().toString());
        CanonicalTelemetryEvent db = new TelemetryCanonicalizer(MAPPER, Clock.systemUTC())
                .canonicalizeAt(CanonicalJson.bytes(database), RUN_ID, TransportMetadata.replay(), INGEST);
        assertThat(store.accept(auth).status()).isEqualTo(IngestResult.Status.ACCEPTED);
        assertThat(store.accept(db).status()).isEqualTo(IngestResult.Status.ACCEPTED);
        assertThat(store.acceptedCount()).isEqualTo(2);
    }

    @Test
    void conflictingIdentityNeverOverwritesAcceptedEvidence() throws IOException {
        DurableCollectionStore store = new DurableCollectionStore(temp, spec(), MAPPER);
        CanonicalTelemetryEvent first = canonical("auth.valid.json");
        Path path = store.accept(first).evidencePath();
        byte[] before = Files.readAllBytes(path);
        ObjectNode changed = fixtureNode("auth.valid.json");
        changed.withObject("/payload").put("role", "ADMIN");
        CanonicalTelemetryEvent conflict = new TelemetryCanonicalizer(MAPPER, Clock.systemUTC())
                .canonicalizeAt(CanonicalJson.bytes(changed), RUN_ID, TransportMetadata.replay(), INGEST);
        assertThat(store.accept(conflict).status()).isEqualTo(IngestResult.Status.CONFLICT);
        assertThat(store.status()).isEqualTo("REJECTED");
        assertThat(Files.readAllBytes(path)).isEqualTo(before);
        assertThat(canonicalFiles(store.runRoot())).hasSize(1);
        store.close();

        DurableCollectionStore restarted = new DurableCollectionStore(temp, spec(), MAPPER);
        assertThat(restarted.status()).isEqualTo("REJECTED");
        assertThat(restarted.conflictCount()).isEqualTo(1);
    }

    @Test
    void stagedOnlyCrashIsIgnoredAndCanonicalPromotionIsReconciled() throws IOException {
        CanonicalTelemetryEvent event = canonical("auth.valid.json");
        AtomicBoolean fail = new AtomicBoolean(true);
        DurableCollectionStore staged = new DurableCollectionStore(temp.resolve("staged"), spec(), MAPPER,
                stage -> { if (stage == DurableCollectionStore.FailureStage.AFTER_STAGING && fail.getAndSet(false))
                    throw new IOException("injected after staging"); });
        assertThatThrownBy(() -> staged.accept(event)).isInstanceOf(CollectionIntegrityException.class);
        staged.close();
        DurableCollectionStore stagedRestart = new DurableCollectionStore(temp.resolve("staged"), spec(), MAPPER);
        assertThat(stagedRestart.acceptedCount()).isZero();
        assertThat(stagedRestart.accept(event).status()).isEqualTo(IngestResult.Status.ACCEPTED);

        fail.set(true);
        DurableCollectionStore checksumOnly = new DurableCollectionStore(
                temp.resolve("checksum-only"), spec(), MAPPER,
                stage -> { if (stage == DurableCollectionStore.FailureStage.AFTER_CHECKSUM_PROMOTION
                        && fail.getAndSet(false)) throw new IOException("injected after checksum promotion"); });
        assertThatThrownBy(() -> checksumOnly.accept(event)).isInstanceOf(CollectionIntegrityException.class);
        checksumOnly.close();
        DurableCollectionStore checksumRestart = new DurableCollectionStore(
                temp.resolve("checksum-only"), spec(), MAPPER);
        assertThat(checksumRestart.acceptedCount()).isZero();
        assertThat(checksumRestart.accept(event).status()).isEqualTo(IngestResult.Status.ACCEPTED);

        fail.set(true);
        DurableCollectionStore promoted = new DurableCollectionStore(temp.resolve("promoted"), spec(), MAPPER,
                stage -> { if (stage == DurableCollectionStore.FailureStage.AFTER_PROMOTION && fail.getAndSet(false))
                    throw new IOException("injected after promotion"); });
        assertThatThrownBy(() -> promoted.accept(event)).isInstanceOf(CollectionIntegrityException.class);
        promoted.close();
        DurableCollectionStore promotedRestart = new DurableCollectionStore(temp.resolve("promoted"), spec(), MAPPER);
        assertThat(promotedRestart.acceptedCount()).isEqualTo(1);
        assertThat(promotedRestart.accept(event).status()).isEqualTo(IngestResult.Status.DUPLICATE);
    }

    @Test
    void collectionRunImmutableBindingsCannotChangeAcrossRestart() {
        DurableCollectionStore original = new DurableCollectionStore(temp, spec(), MAPPER);
        original.close();
        CollectionRunSpec changed = new CollectionRunSpec(RUN_ID, "a".repeat(64), "different-revision",
                spec().startedAt(), CollectionRunSpec.REQUIRED_TOPICS, spec().pseudonymEpochs());
        assertThatThrownBy(() -> new DurableCollectionStore(temp, changed, MAPPER))
                .isInstanceOf(CollectionIntegrityException.class);
    }

    @Test
    void beforeStagingAndAfterRegistryCrashConvergeDeterministically() throws IOException {
        CanonicalTelemetryEvent event = canonical("auth.valid.json");
        DurableCollectionStore before = new DurableCollectionStore(temp.resolve("before"), spec(), MAPPER,
                stage -> { if (stage == DurableCollectionStore.FailureStage.BEFORE_STAGING)
                    throw new IOException("injected before staging"); });
        assertThatThrownBy(() -> before.accept(event)).isInstanceOf(CollectionIntegrityException.class);
        before.close();
        assertThat(new DurableCollectionStore(temp.resolve("before"), spec(), MAPPER).acceptedCount()).isZero();

        AtomicBoolean fail = new AtomicBoolean(true);
        DurableCollectionStore after = new DurableCollectionStore(temp.resolve("after"), spec(), MAPPER,
                stage -> { if (stage == DurableCollectionStore.FailureStage.AFTER_REGISTRY && fail.getAndSet(false))
                    throw new IOException("injected after registry"); });
        assertThatThrownBy(() -> after.accept(event)).isInstanceOf(CollectionIntegrityException.class);
        after.close();
        DurableCollectionStore restarted = new DurableCollectionStore(temp.resolve("after"), spec(), MAPPER);
        assertThat(restarted.accept(event).status()).isEqualTo(IngestResult.Status.DUPLICATE);
    }

    @Test
    void corruptRegistryAndCanonicalEvidenceFailClosed() throws IOException {
        DurableCollectionStore registryStore = new DurableCollectionStore(temp.resolve("registry"), spec(), MAPPER);
        registryStore.accept(canonical("auth.valid.json"));
        Path registry = first(registryStore.runRoot(), path -> path.toString().endsWith(".json")
                && path.toString().contains("registry"));
        Files.writeString(registry, "{}\n", StandardCharsets.UTF_8);
        registryStore.close();
        assertThatThrownBy(() -> new DurableCollectionStore(temp.resolve("registry"), spec(), MAPPER))
                .isInstanceOf(CollectionIntegrityException.class);

        DurableCollectionStore canonicalStore = new DurableCollectionStore(temp.resolve("canonical"), spec(), MAPPER);
        Path canonical = canonicalStore.accept(canonical("auth.valid.json")).evidencePath();
        Files.writeString(canonical, "{}\n", StandardCharsets.UTF_8);
        canonicalStore.close();
        assertThatThrownBy(() -> new DurableCollectionStore(temp.resolve("canonical"), spec(), MAPPER))
                .isInstanceOf(CollectionIntegrityException.class);
    }

    @Test
    void invalidInputQuarantineRetainsOnlySafeDigestMetadata() throws IOException {
        DurableCollectionStore store = new DurableCollectionStore(temp, spec(), MAPPER);
        TelemetryCollectorCore core = new TelemetryCollectorCore(MAPPER, Clock.fixed(INGEST, ZoneOffset.UTC),
                spec(), store);
        byte[] forbidden = "{\"password\":\"raw-secret-sentinel\",\"Authorization\":\"Bearer token\"}"
                .getBytes(StandardCharsets.UTF_8);
        IngestResult result = core.ingest(forbidden,
                new TransportMetadata("sentinel.telemetry.v2.auth", 0, 1L));
        String evidence = Files.readString(result.evidencePath(), StandardCharsets.UTF_8);
        assertThat(result.status()).isEqualTo(IngestResult.Status.QUARANTINED);
        assertThat(evidence).doesNotContain("raw-secret-sentinel", "Bearer token", "password", "Authorization");
        assertThat(evidence).contains(CanonicalJson.sha256(forbidden));
    }

    @Test
    void inconsistentEpochRejectsRunAndSealedManifestBindsIntegrity() throws IOException {
        DurableCollectionStore rejected = new DurableCollectionStore(temp.resolve("rejected"), spec(), MAPPER);
        ObjectNode wrong = fixtureNode("auth.valid.json");
        wrong.withObject("/pseudonym_contexts/source").put("key_epoch", "other-epoch");
        CanonicalTelemetryEvent event = new TelemetryCanonicalizer(MAPPER, Clock.systemUTC())
                .canonicalizeAt(CanonicalJson.bytes(wrong), RUN_ID, TransportMetadata.replay(), INGEST);
        assertThat(rejected.accept(event).status()).isEqualTo(IngestResult.Status.QUARANTINED);
        assertThat(rejected.status()).isEqualTo("REJECTED");

        DurableCollectionStore sealed = new DurableCollectionStore(temp.resolve("sealed"), spec(), MAPPER);
        sealed.accept(canonical("database.valid.json"));
        sealed.seal();
        assertThat(sealed.status()).isEqualTo("SEALED");
        assertThat(sealed.runRoot().resolve("manifest.json")).isRegularFile();
        assertThat(sealed.runRoot().resolve("SHA256SUMS.txt")).isRegularFile();
    }

    @Test
    void explicitOfflineFinalizationSealsOffsetsAndIsIdempotent() throws IOException {
        DurableCollectionStore collecting = new DurableCollectionStore(temp, spec(), MAPPER);
        CanonicalTelemetryEvent event = canonical("database.valid.json");
        IngestResult accepted = collecting.accept(event);
        OffsetEvidenceStore offsets = new OffsetEvidenceStore(temp, RUN_ID, MAPPER, collecting);
        TransportMetadata transport = new TransportMetadata("sentinel.telemetry.v2.database", 0, 7L);
        offsets.processed(transport, accepted);
        offsets.acknowledgementRequested(transport.topic(), transport.partition(), transport.offset());
        collecting.close();

        DurableCollectionStore finalizer = DurableCollectionStore.openForFinalization(temp, spec(), MAPPER);
        finalizer.seal();
        byte[] firstSums = Files.readAllBytes(finalizer.runRoot().resolve("SHA256SUMS.txt"));
        finalizer.seal();
        assertThat(Files.readAllBytes(finalizer.runRoot().resolve("SHA256SUMS.txt"))).isEqualTo(firstSums);
        assertThat(finalizer.status()).isEqualTo("SEALED");
        assertThatThrownBy(() -> finalizer.accept(event)).isInstanceOf(CollectionIntegrityException.class);
        OffsetEvidenceStore sealedOffsets = new OffsetEvidenceStore(temp, RUN_ID, MAPPER, finalizer);
        assertThatThrownBy(() -> sealedOffsets.collectorFailure(transport.topic(), transport.partition()))
                .isInstanceOf(CollectionIntegrityException.class);
        finalizer.close();
    }

    @Test
    void activeCollectorLockAndUnresolvedStagingPreventFinalization() throws IOException {
        DurableCollectionStore collecting = new DurableCollectionStore(temp, spec(), MAPPER);
        assertThatThrownBy(() -> DurableCollectionStore.openForFinalization(temp, spec(), MAPPER))
                .isInstanceOf(CollectionIntegrityException.class)
                .hasMessageContaining("active in another process");
        collecting.close();
        Path unresolved = temp.resolve("runs").resolve(RUN_ID.toString()).resolve(".staging")
                .resolve("unfinished.partial");
        Files.writeString(unresolved, "unfinished", StandardCharsets.UTF_8);
        assertThatThrownBy(() -> DurableCollectionStore.openForFinalization(temp, spec(), MAPPER))
                .isInstanceOf(CollectionIntegrityException.class)
                .hasMessageContaining("unresolved staging");
    }

    @Test
    void rejectedOrCorruptRunCannotBeSealed() throws IOException {
        DurableCollectionStore rejected = new DurableCollectionStore(temp.resolve("rejected"), spec(), MAPPER);
        CanonicalTelemetryEvent first = canonical("auth.valid.json");
        rejected.accept(first);
        ObjectNode changed = fixtureNode("auth.valid.json");
        changed.withObject("/payload").put("role", "ADMIN");
        CanonicalTelemetryEvent conflict = new TelemetryCanonicalizer(MAPPER, Clock.systemUTC())
                .canonicalizeAt(CanonicalJson.bytes(changed), RUN_ID, TransportMetadata.replay(), INGEST);
        rejected.accept(conflict);
        assertThatThrownBy(rejected::seal).isInstanceOf(CollectionIntegrityException.class);
        assertThat(rejected.status()).isEqualTo("REJECTED");
        rejected.close();

        DurableCollectionStore corrupt = new DurableCollectionStore(temp.resolve("corrupt"), spec(), MAPPER);
        Path evidence = corrupt.accept(canonical("database.valid.json")).evidencePath();
        Files.writeString(evidence, "{}\n", StandardCharsets.UTF_8);
        assertThatThrownBy(corrupt::seal).isInstanceOf(CollectionIntegrityException.class);
        assertThat(corrupt.status()).isEqualTo("COLLECTING");
        corrupt.close();
    }

    private static List<Path> canonicalFiles(Path root) throws IOException {
        try (Stream<Path> paths = Files.walk(root.resolve("canonical"))) {
            return paths.filter(path -> path.toString().endsWith(".jsonl")).toList();
        }
    }

    private static Path first(Path root, java.util.function.Predicate<Path> predicate) throws IOException {
        try (Stream<Path> paths = Files.walk(root)) {
            return paths.filter(Files::isRegularFile).filter(predicate).findFirst().orElseThrow();
        }
    }
}
