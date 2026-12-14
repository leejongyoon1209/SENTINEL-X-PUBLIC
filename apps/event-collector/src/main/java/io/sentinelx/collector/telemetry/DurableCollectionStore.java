package io.sentinelx.collector.telemetry;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

public final class DurableCollectionStore implements AutoCloseable {
    private static final DateTimeFormatter UTC = new DateTimeFormatterBuilder().appendInstant(6).toFormatter();
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter HOUR = DateTimeFormatter.ofPattern("HH").withZone(ZoneOffset.UTC);
    private static final Pattern PART = Pattern.compile("part-([0-9]{12})\\.(jsonl|sha256)");
    private static final Pattern QUARANTINE = Pattern.compile("index-([0-9]{12})\\.jsonl");
    private static final Set<String> REGISTRY_FIELDS = Set.of("telemetry_source", "event_id",
            "source_payload_sha256", "relative_path", "file_sha256", "first_ingest_time", "duplicate_count",
            "conflict", "entry_sha256");

    private final Path root;
    private final Path runRoot;
    private final Path canonicalRoot;
    private final Path registryRoot;
    private final Path stagingRoot;
    private final Path quarantineRoot;
    private final ObjectMapper mapper;
    private final CanonicalEnvelopeValidator envelopeValidator;
    private final CollectionRunSpec spec;
    private final FailureInjector failureInjector;
    private ResearchCollectorRoot researchRoot;
    private FileChannel lifecycleLockChannel;
    private FileLock lifecycleLock;
    private final Map<EventKey, RegistryEntry> registry = new HashMap<>();
    private final Map<String, Path> foreignTransportIndex = new HashMap<>();
    private final EnumMap<TelemetrySource, Long> acceptedBySource = new EnumMap<>(TelemetrySource.class);
    private long quarantineCount;
    private String status = "COLLECTING";

    public DurableCollectionStore(Path root, CollectionRunSpec spec, ObjectMapper mapper) {
        this(root, spec, mapper, stage -> {}, false);
    }

    DurableCollectionStore(Path root, CollectionRunSpec spec, ObjectMapper mapper, FailureInjector failureInjector) {
        this(root, spec, mapper, failureInjector, false);
    }

    public static DurableCollectionStore openForFinalization(
            Path root, CollectionRunSpec spec, ObjectMapper mapper) {
        return new DurableCollectionStore(root, spec, mapper, stage -> {}, true);
    }

    private DurableCollectionStore(Path root, CollectionRunSpec spec, ObjectMapper mapper,
            FailureInjector failureInjector, boolean finalizationOnly) {
        this(root, spec, mapper, failureInjector, finalizationOnly, null);
    }

    static DurableCollectionStore openDedicatedOffline(ResearchCollectorRoot owned, CollectionRunSpec spec,
            ObjectMapper mapper) throws IOException {
        return openDedicatedOffline(owned,spec,mapper,stage -> {});
    }
    static DurableCollectionStore openDedicatedOffline(ResearchCollectorRoot owned, CollectionRunSpec spec,
            ObjectMapper mapper, FailureInjector failures) throws IOException {
        Path root=owned.consume(spec);
        return new DurableCollectionStore(root,spec,mapper,failures,false,owned);
    }

    private DurableCollectionStore(Path root, CollectionRunSpec spec, ObjectMapper mapper,
            FailureInjector failureInjector, boolean finalizationOnly, ResearchCollectorRoot owned) {
        this.root = root.toAbsolutePath().normalize();
        this.spec = spec;
        this.mapper = mapper;
        this.failureInjector = failureInjector;
        this.researchRoot = owned;
        this.envelopeValidator = new CanonicalEnvelopeValidator(mapper);
        this.runRoot = this.root.resolve("runs").resolve(spec.runId().toString());
        this.canonicalRoot = runRoot.resolve("canonical");
        this.registryRoot = runRoot.resolve("registry");
        this.stagingRoot = runRoot.resolve(".staging");
        this.quarantineRoot = runRoot.resolve("quarantine");
        try {
            if(owned==null) ResearchCollectorRoot.rejectUnguarded(this.root);
            else owned.requireOwned();
            if (finalizationOnly && !Files.isRegularFile(runRoot.resolve("run.json")))
                throw new CollectionIntegrityException("configured collection run does not exist");
            acquireLifecycleLock();
            Files.createDirectories(canonicalRoot);
            Files.createDirectories(registryRoot);
            Files.createDirectories(stagingRoot);
            Files.createDirectories(quarantineRoot);
            verifyOrCreateRun();
            boolean immutable = !"COLLECTING".equals(status);
            if (finalizationOnly || immutable || owned != null) requireNoUnresolvedArtifacts();
            else discardUncommittedArtifacts();
            reconcile(!finalizationOnly && !immutable && owned == null);
            if ("SEALED".equals(status)) verifySealedArtifacts();
            if (!finalizationOnly && !immutable) persistRunState();
        } catch (IOException exception) {
            close();
            throw new CollectionIntegrityException("collection store initialization failed", exception);
        } catch (RuntimeException exception) {
            close();
            throw exception;
        }
    }

    public synchronized IngestResult accept(CanonicalTelemetryEvent event) {
        requireCollecting();
        if (!event.collectionRunId().equals(spec.runId()))
            throw new CollectionIntegrityException("canonical event run ID mismatch");
        String epochError = epochError(event.document().get("pseudonym_contexts"));
        if (epochError != null) {
            return quarantine("PSEUDONYM_EPOCH_INCONSISTENCY", "$.pseudonym_contexts", event.telemetrySource(),
                    event.eventId(), event.ingestTime(), TransportMetadata.replay(), event.canonicalBytes());
        }
        EventKey key = new EventKey(event.telemetrySource(), event.eventId());
        RegistryEntry existing = registry.get(key);
        if (existing != null) {
            if (existing.sourcePayloadSha256().equals(event.sourcePayloadSha256())) {
                RegistryEntry updated = existing.withDuplicateCount(existing.duplicateCount() + 1);
                persistRegistry(updated);
                registry.put(key, updated);
                persistRunState();
                return new IngestResult(IngestResult.Status.DUPLICATE, "DUPLICATE", runRoot.resolve(updated.relativePath()));
            }
            RegistryEntry conflicted = existing.withConflict(true);
            persistRegistry(conflicted);
            registry.put(key, conflicted);
            return quarantine("CONFLICTING_EVENT_ID", "$.event_id", event.telemetrySource(), event.eventId(),
                    event.ingestTime(), TransportMetadata.replay(), event.canonicalBytes());
        }

        try {
            failureInjector.at(FailureStage.BEFORE_STAGING);
            Path directory = canonicalRoot.resolve(event.telemetrySource().name())
                    .resolve("event-date=" + DAY.format(event.eventTime()))
                    .resolve("hour=" + HOUR.format(event.eventTime()));
            Files.createDirectories(directory);
            long sequence = nextPartSequence(directory);
            String base = "part-" + String.format("%012d", sequence);
            Path finalData = directory.resolve(base + ".jsonl");
            Path finalChecksum = directory.resolve(base + ".sha256");
            String token = UUID.randomUUID().toString();
            Path stagedData = stagingRoot.resolve(token + ".jsonl.partial");
            Path stagedChecksum = stagingRoot.resolve(token + ".sha256.partial");
            byte[] data = appendLf(event.canonicalBytes());
            String fileHash = CanonicalJson.sha256(data);
            writeNewForced(stagedData, data);
            writeNewForced(stagedChecksum, (fileHash + "  " + finalData.getFileName() + "\n").getBytes(StandardCharsets.UTF_8));
            failureInjector.at(FailureStage.AFTER_STAGING);
            atomicMoveNew(stagedChecksum, finalChecksum);
            failureInjector.at(FailureStage.AFTER_CHECKSUM_PROMOTION);
            atomicMoveNew(stagedData, finalData);
            failureInjector.at(FailureStage.AFTER_PROMOTION);
            String relative = logicalRelative(finalData);
            RegistryEntry entry = new RegistryEntry(event.telemetrySource(), event.eventId(),
                    event.sourcePayloadSha256(), relative, fileHash, UTC.format(event.ingestTime()), 0, false);
            persistRegistry(entry);
            registry.put(key, entry);
            acceptedBySource.merge(event.telemetrySource(), 1L, Long::sum);
            persistRunState();
            failureInjector.at(FailureStage.AFTER_REGISTRY);
            return new IngestResult(IngestResult.Status.ACCEPTED, "ACCEPTED", finalData);
        } catch (IOException exception) {
            throw new CollectionIntegrityException("canonical evidence promotion failed", exception);
        }
    }

    public synchronized IngestResult quarantine(String code, String path, TelemetrySource source, UUID eventId,
            Instant receivedAt, TransportMetadata transport, byte[] receivedBytes) {
        requireResearchOwnership();
        if (status.equals("SEALED")) throw new CollectionIntegrityException("sealed run cannot accept quarantine evidence");
        try {
            long sequence = nextQuarantineSequence();
            Path destination = quarantineRoot.resolve("index-" + String.format("%012d", sequence) + ".jsonl");
            ObjectNode evidence = mapper.createObjectNode();
            evidence.put("collection_run_id", spec.runId().toString());
            evidence.put("failure_category", sanitizeCode(code));
            evidence.put("validation_path", sanitizePath(path));
            if (source == null) evidence.putNull("telemetry_source"); else evidence.put("telemetry_source", source.name());
            if (eventId == null) evidence.putNull("event_id"); else evidence.put("event_id", eventId.toString());
            evidence.put("received_time", UTC.format(receivedAt));
            if (transport.topic() == null) evidence.putNull("topic"); else evidence.put("topic", transport.topic());
            if (transport.partition() == null) evidence.putNull("partition"); else evidence.put("partition", transport.partition());
            if (transport.offset() == null) evidence.putNull("offset"); else evidence.put("offset", transport.offset());
            evidence.put("payload_byte_length", receivedBytes.length);
            evidence.put("received_bytes_sha256", CanonicalJson.sha256(receivedBytes));
            writeAtomicNew(destination, appendLf(CanonicalJson.bytes(evidence)));
            quarantineCount++;
            status = "REJECTED";
            persistRunState();
            return new IngestResult(code.equals("CONFLICTING_EVENT_ID") ? IngestResult.Status.CONFLICT
                    : IngestResult.Status.QUARANTINED, sanitizeCode(code), destination);
        } catch (IOException exception) {
            throw new CollectionIntegrityException("quarantine evidence write failed", exception);
        }
    }

    /** Records a foreign-run transport observation without poisoning the active run. */
    public synchronized IngestResult isolateForeignTransport(TelemetrySource source, UUID eventId,
            Instant receivedAt, TransportMetadata transport, byte[] receivedBytes) {
        return writeQuarantineEvidence("FOREIGN_COLLECTION_RUN", "$transport", source, eventId,
                receivedAt, transport, receivedBytes, false);
    }

    private IngestResult writeQuarantineEvidence(String code, String path, TelemetrySource source, UUID eventId,
            Instant receivedAt, TransportMetadata transport, byte[] receivedBytes, boolean fatal) {
        requireResearchOwnership();
        if (status.equals("SEALED")) throw new CollectionIntegrityException("sealed run cannot accept quarantine evidence");
        try {
            if (!fatal) {
                Path existing = findForeignEvidence(transport);
                if (existing != null) return new IngestResult(IngestResult.Status.QUARANTINED,
                        "FOREIGN_COLLECTION_RUN", existing);
            }
            long sequence = nextQuarantineSequence();
            Path destination = quarantineRoot.resolve("index-" + String.format("%012d", sequence) + ".jsonl");
            ObjectNode evidence = mapper.createObjectNode();
            evidence.put("collection_run_id", spec.runId().toString());
            evidence.put("failure_category", sanitizeCode(code));
            evidence.put("validation_path", sanitizePath(path));
            if (source == null) evidence.putNull("telemetry_source"); else evidence.put("telemetry_source", source.name());
            if (eventId == null) evidence.putNull("event_id"); else evidence.put("event_id", eventId.toString());
            evidence.put("received_time", UTC.format(receivedAt));
            if (transport.topic() == null) evidence.putNull("topic"); else evidence.put("topic", transport.topic());
            if (transport.partition() == null) evidence.putNull("partition"); else evidence.put("partition", transport.partition());
            if (transport.offset() == null) evidence.putNull("offset"); else evidence.put("offset", transport.offset());
            evidence.put("payload_byte_length", receivedBytes.length);
            evidence.put("received_bytes_sha256", CanonicalJson.sha256(receivedBytes));
            writeAtomicNew(destination, appendLf(CanonicalJson.bytes(evidence)));
            quarantineCount++;
            if (!fatal) foreignTransportIndex.put(transportKey(transport), destination);
            if (fatal) { status = "REJECTED"; persistRunState(); }
            else persistRunState();
            return new IngestResult(IngestResult.Status.QUARANTINED, sanitizeCode(code), destination);
        } catch (IOException exception) {
            throw new CollectionIntegrityException("quarantine evidence write failed", exception);
        }
    }

    public synchronized void seal() {
        if (status.equals("SEALED")) {
            verifySealedArtifacts();
            return;
        }
        requireCollecting();
        requireNoUnresolvedArtifacts();
        // Dedicated evidence loss must never become a repaired success at seal.
        // Ordinary native mutable collection retains its compatible repair path.
        reconcile(researchRoot == null);
        requireCollecting();
        try {
            status = "FINALIZING";
            persistRunState();
            byte[] sealedRunState = runStateBytes("SEALED");
            List<Path> evidenceFiles = evidenceFiles();
            ObjectNode manifest = mapper.createObjectNode();
            manifest.put("collection_run_id", spec.runId().toString());
            manifest.put("schema_bundle_sha256", spec.schemaBundleSha256());
            manifest.put("collector_revision", spec.collectorRevision());
            manifest.put("started_at", UTC.format(spec.startedAt()));
            manifest.put("canonical_schema_version", TelemetryCanonicalizer.CANONICAL_SCHEMA_VERSION);
            manifest.put("source_schema_version", SourceSchema.VERSION);
            manifest.put("run_state", "SEALED");
            ArrayNode topics = manifest.putArray("source_topics");
            spec.sourceTopics().stream().sorted().forEach(topics::add);
            ObjectNode epochs = manifest.putObject("pseudonym_epochs");
            spec.pseudonymEpochs().entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(entry -> {
                ObjectNode value = epochs.putObject(entry.getKey());
                value.put("key_version", entry.getValue().keyVersion());
                value.put("key_epoch", entry.getValue().keyEpoch());
            });
            manifest.put("accepted_count", registry.size());
            manifest.put("duplicate_count", duplicateCount());
            manifest.put("conflict_count", conflictCount());
            manifest.put("quarantined_count", quarantineCount);
            ArrayNode files = manifest.putArray("files");
            for (Path file : evidenceFiles) {
                ObjectNode item = files.addObject();
                item.put("path", logicalRelative(file));
                item.put("bytes", Files.size(file));
                item.put("sha256", CanonicalJson.sha256(Files.readAllBytes(file)));
            }
            ObjectNode runItem = files.addObject();
            runItem.put("path", "run.json");
            runItem.put("bytes", sealedRunState.length);
            runItem.put("sha256", CanonicalJson.sha256(sealedRunState));
            Path manifestPath = runRoot.resolve("manifest.json");
            writeAtomicNew(manifestPath, appendLf(CanonicalJson.bytes(manifest)));
            evidenceFiles = new ArrayList<>(evidenceFiles);
            evidenceFiles.add(manifestPath);
            evidenceFiles.sort(Comparator.comparing(this::logicalRelative));
            StringBuilder sums = new StringBuilder();
            for (Path file : evidenceFiles) {
                sums.append(CanonicalJson.sha256(Files.readAllBytes(file))).append("  ")
                        .append(logicalRelative(file)).append('\n');
            }
            sums.append(CanonicalJson.sha256(sealedRunState)).append("  run.json\n");
            writeAtomicNew(runRoot.resolve("SHA256SUMS.txt"), sums.toString().getBytes(StandardCharsets.UTF_8));
            writeAtomicReplace(runRoot.resolve("run.json"), sealedRunState);
            status = "SEALED";
            verifySealedArtifacts();
        } catch (IOException exception) {
            throw new CollectionIntegrityException("collection sealing failed", exception);
        }
    }

    public Path runRoot() { return runRoot; }

    /** Restricted B2 readback after the native forced-write boundary; no broker-finality claim. */
    public synchronized Map<String, Object> deliveryProof(IngestResult result) {
        try {
            Path path = result.evidencePath().toAbsolutePath().normalize();
            if (!path.startsWith(runRoot) || Files.isSymbolicLink(path) || Files.size(path) > 2 * 1024 * 1024)
                throw new CollectionIntegrityException("B2_UNSAFE_DISPOSITION");
            byte[] bytes = Files.readAllBytes(path);
            Map<String, Object> proof = new HashMap<>();
            proof.put("file_sha256", CanonicalJson.sha256(bytes));
            proof.put("native_outcome", result.status().name());
            proof.put("failure_category", sanitizeCode(result.code()));
            proof.put("schema_bundle_sha256", spec.schemaBundleSha256());
            proof.put("collection_run_id", spec.runId().toString());
            if (result.status() == IngestResult.Status.ACCEPTED || result.status() == IngestResult.Status.DUPLICATE) {
                if (bytes.length == 0 || bytes[bytes.length - 1] != '\n') throw new CollectionIntegrityException("B2_TRUNCATED_DISPOSITION");
                var event = envelopeValidator.parse(java.util.Arrays.copyOf(bytes, bytes.length - 1));
                Path registryFile = registryRoot.resolve(event.telemetrySource().name()).resolve(event.eventId() + ".json");
                if (Files.size(registryFile) > 8192) throw new CollectionIntegrityException("B2_REGISTRY_SIZE");
                var entry = readRegistry(registryFile);
                if (!entry.relativePath().equals(logicalRelative(path)) || !entry.fileSha256().equals(CanonicalJson.sha256(bytes))
                        || !entry.sourcePayloadSha256().equals(event.sourcePayloadSha256()) || entry.conflict())
                    throw new CollectionIntegrityException("B2_REGISTRY_DISPOSITION_CONFLICT");
                proof.put("telemetry_source", event.telemetrySource().name());
                proof.put("event_id", event.eventId().toString());
                proof.put("source_payload_sha256", event.sourcePayloadSha256());
                proof.put("event_time", UTC.format(event.eventTime()));
                proof.put("ingest_time", UTC.format(event.ingestTime()));
                proof.put("duplicate_count", entry.duplicateCount());
                proof.put("file_ref", "canonical-" + event.telemetrySource().name().toLowerCase(java.util.Locale.ROOT).replace('_', '-') + "-" + event.eventId());
                var nativePosition = event.document().path("provenance");
                proof.put("topic", nativePosition.path("topic").asText());
                proof.put("partition", nativePosition.path("partition").asInt());
                proof.put("offset", nativePosition.path("offset").asLong());
                var contexts = new HashMap<String, Object>();
                for (var entryEpoch : spec.pseudonymEpochs().entrySet()) {
                    contexts.put(entryEpoch.getKey().toUpperCase(java.util.Locale.ROOT), Map.of(
                            "key_version", entryEpoch.getValue().keyVersion(), "key_epoch", entryEpoch.getValue().keyEpoch()));
                }
                proof.put("epochs", contexts);
            } else {
                var index = mapper.readTree(bytes);
                if (!spec.runId().toString().equals(index.path("collection_run_id").asText())
                        || !result.code().equals(index.path("failure_category").asText()))
                    throw new CollectionIntegrityException("B2_QUARANTINE_READBACK_CONFLICT");
                proof.put("received_time", index.path("received_time").asText());
                proof.put("native_received_bytes_sha256", index.path("received_bytes_sha256").asText());
                proof.put("file_ref", "quarantine-" + CanonicalJson.sha256(bytes).substring(0, 40));
            }
            return java.util.Collections.unmodifiableMap(proof);
        } catch (IOException exception) {
            throw new CollectionIntegrityException("B2_DISPOSITION_READBACK_FAILED", exception);
        }
    }
    public synchronized long acceptedCount() { return registry.size(); }
    public synchronized long duplicateCount() { return registry.values().stream().mapToLong(RegistryEntry::duplicateCount).sum(); }
    public synchronized long conflictCount() { return registry.values().stream().filter(RegistryEntry::conflict).count(); }
    public synchronized long quarantineCount() { return quarantineCount; }
    public synchronized String status() { return status; }

    public synchronized void requireOffsetEvidenceWritable() {
        requireResearchOwnership();
        if (status.equals("SEALED") || status.equals("FINALIZING"))
            throw new CollectionIntegrityException("collection run offset evidence is immutable: " + status);
    }

    void requireOffsetRoot(Path expectedRoot, UUID runId) {
        if(!root.equals(expectedRoot.toAbsolutePath().normalize()) || !spec.runId().equals(runId))
            throw new CollectionIntegrityException("C1_OFFSET_ROOT_BINDING");
        requireResearchOwnership();
    }

    @Override
    public synchronized void close() {
        try {
            if (lifecycleLock != null && lifecycleLock.isValid()) lifecycleLock.release();
            if (lifecycleLockChannel != null && lifecycleLockChannel.isOpen()) lifecycleLockChannel.close();
        } catch (IOException exception) {
            throw new CollectionIntegrityException("collection lifecycle lock release failed", exception);
        } finally {
            lifecycleLock = null;
            lifecycleLockChannel = null;
        }
    }

    public synchronized void verifySealedArtifacts() {
        if (!status.equals("SEALED"))
            throw new CollectionIntegrityException("collection run is not sealed: " + status);
        try {
            Path manifestPath = runRoot.resolve("manifest.json");
            Path sumsPath = runRoot.resolve("SHA256SUMS.txt");
            if (!Files.isRegularFile(manifestPath) || !Files.isRegularFile(sumsPath))
                throw new CollectionIntegrityException("sealed inventory artifacts are missing");
            JsonNode manifest = mapper.readTree(Files.readAllBytes(manifestPath));
            if (manifest == null || !manifest.isObject()
                    || !spec.runId().toString().equals(textOrNull(manifest, "collection_run_id"))
                    || !spec.schemaBundleSha256().equals(textOrNull(manifest, "schema_bundle_sha256"))
                    || !"SEALED".equals(textOrNull(manifest, "run_state")))
                throw new CollectionIntegrityException("sealed manifest identity is invalid");
            List<Path> expectedFiles = new ArrayList<>(evidenceFiles());
            expectedFiles.add(manifestPath);
            expectedFiles.add(runRoot.resolve("run.json"));
            expectedFiles.sort(Comparator.comparing(this::logicalRelative));
            List<String> lines = Files.readAllLines(sumsPath, StandardCharsets.UTF_8);
            if (lines.size() != expectedFiles.size())
                throw new CollectionIntegrityException("sealed checksum inventory size mismatch");
            for (int index = 0; index < expectedFiles.size(); index++) {
                Path file = expectedFiles.get(index);
                String relative = logicalRelative(file);
                if (relative.isBlank() || relative.startsWith("/") || relative.contains("..")
                        || relative.indexOf('\\') >= 0 || relative.equals("SHA256SUMS.txt"))
                    throw new CollectionIntegrityException("sealed checksum path is unsafe");
                String expected = CanonicalJson.sha256(Files.readAllBytes(file)) + "  " + relative;
                if (!lines.get(index).equals(expected))
                    throw new CollectionIntegrityException("sealed checksum mismatch: " + relative);
            }
        } catch (IOException exception) {
            throw new CollectionIntegrityException("sealed inventory verification failed", exception);
        }
    }

    private void reconcile(boolean repairMissingRegistry) {
        try {
            Map<EventKey, RegistryEntry> canonical = scanCanonicalEvidence();
            Map<EventKey, RegistryEntry> stored = scanRegistry();
            for (Map.Entry<EventKey, RegistryEntry> entry : stored.entrySet()) {
                RegistryEntry evidence = canonical.get(entry.getKey());
                if (evidence == null || !evidence.sameEvidence(entry.getValue()))
                    throw new CollectionIntegrityException("registry references missing or different canonical evidence");
            }
            for (Map.Entry<EventKey, RegistryEntry> entry : canonical.entrySet()) {
                RegistryEntry storedEntry = stored.get(entry.getKey());
                if (storedEntry == null && repairMissingRegistry) persistRegistry(entry.getValue());
                else if (storedEntry == null)
                    throw new CollectionIntegrityException("sealed canonical evidence lacks registry entry");
                else entry.setValue(entry.getValue().withDuplicateCount(storedEntry.duplicateCount()).withConflict(storedEntry.conflict()));
            }
            registry.clear(); registry.putAll(canonical);
            acceptedBySource.clear();
            for (EventKey key : registry.keySet()) acceptedBySource.merge(key.source(), 1L, Long::sum);
            quarantineCount = countQuarantine();
            if (conflictCount() > 0 || countFatalQuarantine() > 0) status = "REJECTED";
        } catch (IOException exception) {
            throw new CollectionIntegrityException("collection reconciliation failed", exception);
        }
    }

    private Map<EventKey, RegistryEntry> scanCanonicalEvidence() throws IOException {
        Map<EventKey, RegistryEntry> result = new HashMap<>();
        if (!Files.exists(canonicalRoot)) return result;
        try (Stream<Path> files = Files.walk(canonicalRoot)) {
            for (Path file : files.filter(path -> path.getFileName().toString().endsWith(".jsonl")).sorted().toList()) {
                Path checksum = file.resolveSibling(file.getFileName().toString().replace(".jsonl", ".sha256"));
                if (!Files.isRegularFile(checksum)) throw new CollectionIntegrityException("canonical evidence lacks checksum: " + logicalRelative(file));
                byte[] bytes = Files.readAllBytes(file);
                String actualHash = CanonicalJson.sha256(bytes);
                String expectedLine = Files.readString(checksum, StandardCharsets.UTF_8);
                if (!expectedLine.equals(actualHash + "  " + file.getFileName() + "\n"))
                    throw new CollectionIntegrityException("canonical checksum mismatch: " + logicalRelative(file));
                if (bytes.length == 0 || bytes[bytes.length - 1] != '\n')
                    throw new CollectionIntegrityException("canonical object is not one LF-terminated record");
                byte[] record = java.util.Arrays.copyOf(bytes, bytes.length - 1);
                CanonicalTelemetryEvent event = envelopeValidator.parse(record);
                if (!java.util.Arrays.equals(record, event.canonicalBytes()))
                    throw new CollectionIntegrityException("canonical object is not JCS serialized");
                EventKey key = new EventKey(event.telemetrySource(), event.eventId());
                RegistryEntry previous = result.putIfAbsent(key, new RegistryEntry(event.telemetrySource(),
                        event.eventId(), event.sourcePayloadSha256(), logicalRelative(file), actualHash,
                        UTC.format(event.ingestTime()), 0, false));
                if (previous != null) throw new CollectionIntegrityException("multiple canonical objects share one typed event identity");
            }
        }
        return result;
    }

    private Map<EventKey, RegistryEntry> scanRegistry() throws IOException {
        Map<EventKey, RegistryEntry> result = new HashMap<>();
        if (!Files.exists(registryRoot)) return result;
        try (Stream<Path> files = Files.walk(registryRoot)) {
            for (Path file : files.filter(path -> path.getFileName().toString().endsWith(".json")).sorted().toList()) {
                RegistryEntry entry = readRegistry(file);
                EventKey key = new EventKey(entry.source(), entry.eventId());
                if (result.putIfAbsent(key, entry) != null) throw new CollectionIntegrityException("duplicate registry key");
            }
        }
        return result;
    }

    private RegistryEntry readRegistry(Path file) throws IOException {
        JsonNode parsed = mapper.readTree(Files.readAllBytes(file));
        if (parsed == null || !parsed.isObject()) throw new CollectionIntegrityException("registry entry is not an object");
        ObjectNode node = (ObjectNode) parsed;
        Set<String> fields = new java.util.HashSet<>(); node.propertyNames().forEach(fields::add);
        if (!fields.equals(REGISTRY_FIELDS)) throw new CollectionIntegrityException("registry fields are invalid");
        String entryHash = node.get("entry_sha256").asText();
        ObjectNode material = node.deepCopy(); material.remove("entry_sha256");
        if (!entryHash.matches("^[0-9a-f]{64}$") || !entryHash.equals(CanonicalJson.sha256(material)))
            throw new CollectionIntegrityException("registry checksum mismatch");
        return new RegistryEntry(TelemetrySource.valueOf(node.get("telemetry_source").asText()),
                UUID.fromString(node.get("event_id").asText()), node.get("source_payload_sha256").asText(),
                node.get("relative_path").asText(), node.get("file_sha256").asText(),
                node.get("first_ingest_time").asText(), node.get("duplicate_count").longValue(),
                node.get("conflict").booleanValue());
    }

    private void persistRegistry(RegistryEntry entry) {
        try {
            Path directory = registryRoot.resolve(entry.source().name()); Files.createDirectories(directory);
            Path destination = directory.resolve(entry.eventId() + ".json");
            ObjectNode material = mapper.createObjectNode();
            material.put("telemetry_source", entry.source().name()); material.put("event_id", entry.eventId().toString());
            material.put("source_payload_sha256", entry.sourcePayloadSha256()); material.put("relative_path", entry.relativePath());
            material.put("file_sha256", entry.fileSha256()); material.put("first_ingest_time", entry.firstIngestTime());
            material.put("duplicate_count", entry.duplicateCount()); material.put("conflict", entry.conflict());
            material.put("entry_sha256", CanonicalJson.sha256(material));
            writeAtomicReplace(destination, appendLf(CanonicalJson.bytes(material)));
        } catch (IOException exception) {
            throw new CollectionIntegrityException("registry update failed", exception);
        }
    }

    private void verifyOrCreateRun() throws IOException {
        Path path = runRoot.resolve("run.json");
        if (!Files.exists(path)) { persistRunState(); return; }
        JsonNode run = mapper.readTree(Files.readAllBytes(path));
        if (run == null || !run.isObject()
                || !spec.runId().toString().equals(textOrNull(run, "collection_run_id"))
                || !spec.schemaBundleSha256().equals(textOrNull(run, "schema_bundle_sha256"))
                || !spec.collectorRevision().equals(textOrNull(run, "collector_revision"))
                || !UTC.format(spec.startedAt()).equals(textOrNull(run, "started_at"))
                || !runTopicsMatch(run.get("source_topics"))
                || !runEpochsMatch(run.get("pseudonym_epochs")))
            throw new CollectionIntegrityException("collection run metadata mismatch");
        String existing = run.get("status").asText();
        if (existing.equals("SEALED") || existing.equals("REJECTED") || existing.equals("FINALIZING"))
            status = existing;
    }

    private void discardUncommittedArtifacts() throws IOException {
        try (Stream<Path> files = Files.walk(runRoot)) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                String name = file.getFileName().toString();
                if (name.endsWith(".partial")) Files.delete(file);
                else if (file.startsWith(canonicalRoot) && name.endsWith(".sha256")) {
                    Path data = file.resolveSibling(name.replace(".sha256", ".jsonl"));
                    if (!Files.exists(data)) Files.delete(file);
                }
            }
        }
    }

    private void acquireLifecycleLock() throws IOException {
        Path lockRoot = root.resolve(".locks");
        Files.createDirectories(lockRoot);
        lifecycleLockChannel = FileChannel.open(lockRoot.resolve(spec.runId() + ".lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        try {
            lifecycleLock = lifecycleLockChannel.tryLock();
        } catch (OverlappingFileLockException exception) {
            lifecycleLock = null;
        }
        if (lifecycleLock == null)
            throw new CollectionIntegrityException("collection run is active in another process");
    }

    private void requireNoUnresolvedArtifacts() {
        try (Stream<Path> files = Files.walk(runRoot)) {
            List<Path> unresolved = files.filter(Files::isRegularFile)
                    .filter(path -> {
                        String name = path.getFileName().toString();
                        return path.startsWith(stagingRoot) || name.endsWith(".partial") || name.endsWith(".tmp");
                    }).toList();
            if (!unresolved.isEmpty())
                throw new CollectionIntegrityException("unresolved staging or temporary artifact prevents seal");
        } catch (IOException exception) {
            throw new CollectionIntegrityException("unresolved artifact audit failed", exception);
        }
    }

    private boolean runTopicsMatch(JsonNode node) {
        if (node == null || !node.isArray()) return false;
        Set<String> topics = new java.util.HashSet<>();
        for (JsonNode value : node) {
            if (!value.isTextual()) return false;
            topics.add(value.asText());
        }
        return topics.equals(spec.sourceTopics()) && topics.size() == node.size();
    }

    private boolean runEpochsMatch(JsonNode node) {
        if (node == null || !node.isObject()) return false;
        Set<String> purposes = new java.util.HashSet<>(); node.propertyNames().forEach(purposes::add);
        if (!purposes.equals(CollectionRunSpec.PURPOSES)) return false;
        for (String purpose : CollectionRunSpec.PURPOSES) {
            JsonNode value = node.get(purpose);
            CollectionRunSpec.KeyEpoch expected = spec.pseudonymEpochs().get(purpose);
            if (value == null || !value.isObject()
                    || !expected.keyVersion().equals(textOrNull(value, "key_version"))
                    || !expected.keyEpoch().equals(textOrNull(value, "key_epoch"))) return false;
        }
        return true;
    }

    private static String textOrNull(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value != null && value.isTextual() ? value.asText() : null;
    }

    private void persistRunState() {
        try {
            writeAtomicReplace(runRoot.resolve("run.json"), runStateBytes(status));
        } catch (IOException exception) {
            throw new CollectionIntegrityException("run metadata update failed", exception);
        }
    }

    private byte[] runStateBytes(String state) {
        ObjectNode run = mapper.createObjectNode();
        run.put("collection_run_id", spec.runId().toString()); run.put("schema_bundle_version", "security-telemetry-schema-v2.0.0");
        run.put("schema_bundle_sha256", spec.schemaBundleSha256()); run.put("collector_revision", spec.collectorRevision());
        run.put("started_at", UTC.format(spec.startedAt())); run.put("status", state);
        ArrayNode topics = run.putArray("source_topics"); spec.sourceTopics().stream().sorted().forEach(topics::add);
        ObjectNode epochs = run.putObject("pseudonym_epochs");
        spec.pseudonymEpochs().entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(entry -> {
            ObjectNode value = epochs.putObject(entry.getKey()); value.put("key_version", entry.getValue().keyVersion()); value.put("key_epoch", entry.getValue().keyEpoch());
        });
        run.put("accepted_count", registry.size()); run.put("duplicate_count", duplicateCount());
        run.put("conflict_count", conflictCount()); run.put("quarantined_count", quarantineCount);
        ObjectNode bySource = run.putObject("accepted_by_source");
        for (TelemetrySource source : TelemetrySource.values()) bySource.put(source.name(), acceptedBySource.getOrDefault(source, 0L));
        return appendLf(CanonicalJson.bytes(run));
    }

    private String epochError(JsonNode contexts) {
        for (String purpose : CollectionRunSpec.PURPOSES) {
            JsonNode context = contexts.get(purpose);
            if (context != null && !context.isNull()) {
                CollectionRunSpec.KeyEpoch expected = spec.pseudonymEpochs().get(purpose);
                if (!expected.keyVersion().equals(context.get("key_version").asText())
                        || !expected.keyEpoch().equals(context.get("key_epoch").asText())) return purpose;
            }
        }
        return null;
    }

    private List<Path> evidenceFiles() throws IOException {
        try (Stream<Path> files = Files.walk(runRoot)) {
            return files.filter(Files::isRegularFile)
                    .filter(path -> !path.startsWith(stagingRoot))
                    .filter(path -> !path.equals(runRoot.resolve("run.json")))
                    .filter(path -> !path.equals(runRoot.resolve("manifest.json")))
                    .filter(path -> !path.equals(runRoot.resolve("SHA256SUMS.txt")))
                    .sorted(Comparator.comparing(this::logicalRelative)).toList();
        }
    }

    private long countQuarantine() throws IOException {
        try (Stream<Path> files = Files.list(quarantineRoot)) {
            long count = 0;
            foreignTransportIndex.clear();
            for (Path file : files.filter(path -> QUARANTINE.matcher(path.getFileName().toString()).matches()).toList()) {
                count++;
                JsonNode node = mapper.readTree(Files.readAllBytes(file));
                if (node != null && "FOREIGN_COLLECTION_RUN".equals(textOrNull(node, "failure_category"))) {
                    foreignTransportIndex.put(transportKey(node), file);
                }
            }
            return count;
        }
    }

    private long countFatalQuarantine() throws IOException {
        try (Stream<Path> files = Files.list(quarantineRoot)) {
            long count = 0;
            for (Path file : files.filter(path -> QUARANTINE.matcher(path.getFileName().toString()).matches()).toList()) {
                JsonNode node = mapper.readTree(Files.readAllBytes(file));
                if (node != null && !"FOREIGN_COLLECTION_RUN".equals(textOrNull(node, "failure_category"))) count++;
            }
            return count;
        }
    }

    private Path findForeignEvidence(TransportMetadata transport) throws IOException {
        return foreignTransportIndex.get(transportKey(transport));
    }

    private boolean sameTransport(JsonNode node, TransportMetadata transport) {
        String topic = textOrNull(node, "topic");
        JsonNode partition = node.get("partition");
        JsonNode offset = node.get("offset");
        return java.util.Objects.equals(topic, transport.topic())
                && java.util.Objects.equals(partition == null || partition.isNull() ? null : partition.intValue(), transport.partition())
                && java.util.Objects.equals(offset == null || offset.isNull() ? null : offset.longValue(), transport.offset());
    }

    private String transportKey(TransportMetadata transport) {
        return transport.topic() + "\u0000" + transport.partition() + "\u0000" + transport.offset();
    }

    private String transportKey(JsonNode node) {
        return textOrNull(node, "topic") + "\u0000" + node.path("partition").asText("null")
                + "\u0000" + node.path("offset").asText("null");
    }

    private long nextPartSequence(Path directory) throws IOException {
        long maximum = 0;
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory)) {
            for (Path file : files) { Matcher match = PART.matcher(file.getFileName().toString()); if (match.matches()) maximum = Math.max(maximum, Long.parseLong(match.group(1))); }
        }
        return maximum + 1;
    }

    private long nextQuarantineSequence() throws IOException {
        long maximum = 0;
        try (DirectoryStream<Path> files = Files.newDirectoryStream(quarantineRoot)) {
            for (Path file : files) { Matcher match = QUARANTINE.matcher(file.getFileName().toString()); if (match.matches()) maximum = Math.max(maximum, Long.parseLong(match.group(1))); }
        }
        return maximum + 1;
    }

    private Path registryPath(RegistryEntry entry) { return registryRoot.resolve(entry.source().name()).resolve(entry.eventId() + ".json"); }
    private String logicalRelative(Path path) { return runRoot.relativize(path.toAbsolutePath().normalize()).toString().replace('\\', '/'); }
    private void requireCollecting() {
        requireResearchOwnership();
        if (!status.equals("COLLECTING")) throw new CollectionIntegrityException("collection run is not collecting: " + status);
    }
    private void requireResearchOwnership() {
        if(researchRoot!=null) {
            if(lifecycleLock==null || !lifecycleLock.isValid())
                throw new CollectionIntegrityException("C1_STORE_CLOSED_OR_UNOWNED");
            try {researchRoot.requireOwned();}
            catch(IOException error) {throw new CollectionIntegrityException("C1_OWNERSHIP_UNCONFIRMED",error);}
        }
    }
    private static byte[] appendLf(byte[] value) { byte[] result = java.util.Arrays.copyOf(value, value.length + 1); result[value.length] = '\n'; return result; }
    private static String sanitizeCode(String value) { return value != null && value.matches("^[A-Z][A-Z0-9_]{0,63}$") ? value : "UNKNOWN_FAILURE"; }
    private static String sanitizePath(String value) { return value != null && value.matches("^\\$([.][A-Za-z0-9_]+)*$") ? value : "$"; }

    private static void writeNewForced(Path path, byte[] bytes) throws IOException {
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ByteBuffer buffer = ByteBuffer.wrap(bytes);
            while (buffer.hasRemaining()) channel.write(buffer);
            channel.force(true);
        }
    }
    private static void writeAtomicNew(Path destination, byte[] bytes) throws IOException {
        Files.createDirectories(destination.getParent());
        Path staged = destination.getParent().resolve("." + destination.getFileName() + "." + UUID.randomUUID() + ".partial");
        writeNewForced(staged, bytes); atomicMoveNew(staged, destination);
    }
    private static void writeAtomicReplace(Path destination, byte[] bytes) throws IOException {
        Files.createDirectories(destination.getParent());
        Path staged = destination.getParent().resolve("." + destination.getFileName() + "." + UUID.randomUUID() + ".partial");
        writeNewForced(staged, bytes);
        try { Files.move(staged, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
        catch (AtomicMoveNotSupportedException exception) { Files.deleteIfExists(staged); throw exception; }
    }
    private static void atomicMoveNew(Path source, Path destination) throws IOException {
        try { Files.move(source, destination, StandardCopyOption.ATOMIC_MOVE); }
        catch (AtomicMoveNotSupportedException exception) { throw exception; }
    }

    enum FailureStage { BEFORE_STAGING, AFTER_STAGING, AFTER_CHECKSUM_PROMOTION, AFTER_PROMOTION, AFTER_REGISTRY }
    @FunctionalInterface interface FailureInjector { void at(FailureStage stage) throws IOException; }
    private record EventKey(TelemetrySource source, UUID eventId) {}
    private record RegistryEntry(TelemetrySource source, UUID eventId, String sourcePayloadSha256,
            String relativePath, String fileSha256, String firstIngestTime, long duplicateCount, boolean conflict) {
        RegistryEntry withDuplicateCount(long value) { return new RegistryEntry(source, eventId, sourcePayloadSha256, relativePath, fileSha256, firstIngestTime, value, conflict); }
        RegistryEntry withConflict(boolean value) { return new RegistryEntry(source, eventId, sourcePayloadSha256, relativePath, fileSha256, firstIngestTime, duplicateCount, value); }
        boolean sameEvidence(RegistryEntry other) { return source == other.source && eventId.equals(other.eventId) && sourcePayloadSha256.equals(other.sourcePayloadSha256) && relativePath.equals(other.relativePath) && fileSha256.equals(other.fileSha256); }
    }
}
