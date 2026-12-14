package io.sentinelx.collector.telemetry;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerGroupMetadata;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.core.ConsumerFactory;
import tools.jackson.databind.ObjectMapper;

/**
 * Dedicated, disabled-startup composition only. This is a local admission fence:
 * ownership can change after the final check and before broker acceptance.
 * Neither this monitor nor the ledger monitor is a broker-wide mutex.
 */
public final class CollectorCommitFence implements AutoCloseable {
    public static final String VERSION = "f1-c2-commit-fence-v1";
    private static final int LIMIT = 4096;
    private final CollectorDeliveryLedger ledger;
    private final ConcurrentKafkaListenerContainerFactory<String, byte[]> factory;
    private ConsumerFactory<String, byte[]> installedFactory;
    private final CollectorDeliveryLedger.Scope scope;
    private final Runnable rootGuard;
    private final Path journal;
    private final Clock clock;
    private final ObjectMapper mapper = new ObjectMapper();
    private final String id = UUID.randomUUID().toString();
    private final Map<String, String> hashes = new TreeMap<>();
    private final Map<TopicPartition, Long> lastAttempt = new HashMap<>();
    private Consumer<String, byte[]> delegate;
    private Thread consumerThread;
    private String generation;
    private Set<TopicPartition> assignment;
    private int sequence;
    private int calls;
    private int returned;
    private int rejectionCount;
    private boolean creationAttempted;
    private boolean terminal;
    private boolean closed;
    private boolean frozen;
    private boolean inCommit;

    private CollectorCommitFence(ConcurrentKafkaListenerContainerFactory<String, byte[]> factory,
            CollectorDeliveryLedger ledger, Runnable rootGuard, Path journal, Clock clock) {
        this.factory = factory;
        this.ledger = Objects.requireNonNull(ledger);
        this.scope = Objects.requireNonNull(ledger.commitScope());
        this.rootGuard = Objects.requireNonNull(rootGuard);
        this.journal = Objects.requireNonNull(journal);
        this.clock = Objects.requireNonNull(clock);
    }

    /** Replaces only the explicitly supplied dedicated factory; never starts it. */
    @SuppressWarnings("unchecked")
    public static CollectorCommitFence install(ConcurrentKafkaListenerContainerFactory<String, byte[]> factory,
            CollectorDeliveryLedger ledger, Runnable rootGuard, Path journal, Clock clock) {
        Objects.requireNonNull(factory);
        ConsumerFactory<? super String, ? super byte[]> original = Objects.requireNonNull(factory.getConsumerFactory());
        CollectorCommitFence fence = new CollectorCommitFence(factory, ledger, rootGuard, journal, clock);
        synchronized (ledger) {
            try {
                factory.setAutoStartup(false);
                fence.checkConfiguration(original.getConfigurationProperties());
                if (original.isAutoCommit()) throw new CollectionIntegrityException("C2_AUTO_COMMIT");
                fence.rootGuard.run();
                fence.createJournal();
                ledger.enableCommitFence();
                ConsumerFactory<String, byte[]> wrapped = (ConsumerFactory<String, byte[]>) Proxy.newProxyInstance(
                        ConsumerFactory.class.getClassLoader(), new Class<?>[] {ConsumerFactory.class},
                        (proxy, method, args) -> fence.factoryCall(proxy, original, method, args));
                fence.installedFactory = wrapped;
                factory.setConsumerFactory(wrapped);
                return fence;
            } catch (RuntimeException | Error failure) {
                fence.invalidate(failure);
                throw new CollectionIntegrityException("C2_INSTALL_FAILED", failure);
            }
        }
    }

    private Object factoryCall(Object proxy, ConsumerFactory<? super String, ? super byte[]> original, Method method,
            Object[] args) throws Throwable {
        if (method.getDeclaringClass() == Object.class) return objectCall(proxy, method, args);
        synchronized (ledger) {
            requireOpen();
            try {
                if (method.getName().equals("isAutoCommit")) {
                    checkConfiguration(original.getConfigurationProperties());
                    if (original.isAutoCommit()) return reject("C2_AUTO_COMMIT");
                    return false;
                }
                if (method.getName().equals("getConfigurationProperties")) {
                    Map<String, Object> config = original.getConfigurationProperties();
                    checkConfiguration(config);
                    return Map.copyOf(config);
                }
                if (!method.getName().equals("createConsumer")) return reject("C2_FACTORY_API_FORBIDDEN");
                if (creationAttempted) return reject("C2_SECOND_CONSUMER");
                creationAttempted = true;
                checkConfiguration(original.getConfigurationProperties());
                if (original.isAutoCommit()) return reject("C2_AUTO_COMMIT");
                if (args != null) for (Object arg : args) {
                    if (arg instanceof Map<?, ?> overrides) checkConfiguration(overrides);
                    if (arg instanceof java.util.Properties properties) {
                        String value = properties.getProperty("enable.auto.commit");
                        if (value != null && !value.equalsIgnoreCase("false"))
                            return reject("C2_AUTO_COMMIT_OVERRIDE");
                    }
                }
                rootGuard.run();
                @SuppressWarnings("unchecked")
                Consumer<String, byte[]> raw = (Consumer<String, byte[]>) invoke(original, method, args);
                delegate = Objects.requireNonNull(raw);
                return Proxy.newProxyInstance(Consumer.class.getClassLoader(), new Class<?>[] {Consumer.class},
                        this::consumerCall);
            } catch (RuntimeException | Error failure) {
                invalidate(failure);
                throw new CollectionIntegrityException("C2_FACTORY_FAILED", failure);
            }
        }
    }

    private Object consumerCall(Object proxy, Method method, Object[] args) throws Throwable {
        if (method.getDeclaringClass() == Object.class) return objectCall(proxy, method, args);
        // Kafka permits cross-thread wakeup; it must not wait behind a blocking poll.
        if (method.getName().equals("wakeup")) return invoke(delegate, method, args);
        synchronized (ledger) {
            String name = method.getName();
            if (name.equals("close")) { close(); return null; }
            requireOpen();
            if (name.equals("commitSync") || name.equals("commitAsync")) return commit(method, args);
            try {
                if (name.equals("poll")) {
                    if (consumerThread == null) consumerThread = Thread.currentThread();
                    if (consumerThread != Thread.currentThread()) return reject("C2_POLL_THREAD");
                    rootGuard.run();
                    Object records = invoke(delegate, method, args);
                    pin();
                    return records;
                }
                return invoke(delegate, method, args);
            } catch (RuntimeException | Error failure) {
                invalidate(failure);
                throw new CollectionIntegrityException("C2_CONSUMER_FAILED", failure);
            }
        }
    }

    private Object commit(Method method, Object[] args) {
        Map<String, Object> data = new HashMap<>();
        boolean intent = false;
        int previousRejections = rejectionCount;
        try {
            requireFactoryPolicy();
            if (!method.getName().equals("commitSync") || args == null || args.length != 2
                    || !(args[0] instanceof Map<?, ?>) || !(args[1] instanceof java.time.Duration))
                return reject("C2_COMMIT_API_FORBIDDEN");
            if (inCommit || consumerThread != Thread.currentThread() || generation == null)
                return reject("C2_COMMIT_CONTEXT");
            @SuppressWarnings("unchecked")
            Map<TopicPartition, OffsetAndMetadata> candidate = Map.copyOf(
                    (Map<TopicPartition, OffsetAndMetadata>) args[0]);
            if (candidate.size() != 1) return reject("C2_COMMIT_MAP");
            var entry = candidate.entrySet().iterator().next();
            if (!entry.getValue().metadata().isEmpty()) return reject("C2_COMMIT_METADATA");
            ledger.requireActiveCommit(candidate);
            rootGuard.run();
            validateOwnership();
            Long prior = lastAttempt.get(entry.getKey());
            if (prior != null && entry.getValue().offset() <= prior)
                return reject("C2_COMMIT_NOT_MONOTONIC");
            // Reserve INTENT, result, and eventual CLOSED before any delegate call.
            if (sequence > LIMIT - 3) return reject("C2_JOURNAL_LIMIT");
            data.put("call_sequence", ++calls);
            data.put("topic", entry.getKey().topic());
            data.put("partition", entry.getKey().partition());
            data.put("next_offset", entry.getValue().offset());
            data.put("broker_state", "UNVERIFIED");
            lastAttempt.put(entry.getKey(), entry.getValue().offset());
            append("COMMIT_INTENT", data);
            intent = true;
            inCommit = true;
            // Recheck after durable INTENT. Residual check-to-broker race still exists.
            rootGuard.run();
            requireFactoryPolicy();
            ledger.requireActiveCommit(candidate);
            validateOwnership();
            delegate.commitSync(candidate, (java.time.Duration) args[1]);
            // A delegate can return after ownership or local eligibility was lost.
            // Submission already happened: any failure here is UNKNOWN, never success.
            rootGuard.run();
            requireFactoryPolicy();
            validateOwnership();
            ledger.requireActiveCommit(candidate);
            ledger.boundarySuccess();
            data.put("local_result", "RETURNED");
            append("CALL_RETURNED", data);
            returned++;
            return null;
        } catch (RuntimeException | Error failure) {
            invalidate(failure);
            if (intent) {
                data.remove("local_result");
                try { append("CALL_UNKNOWN", data); }
                catch (RuntimeException | Error evidence) { failure.addSuppressed(evidence); }
            } else if (rejectionCount == previousRejections) {
                // Ownership/policy/root failures can precede INTENT. Retain a
                // truthful non-submission observation, never an invented UNKNOWN call.
                String code = failure instanceof CollectionIntegrityException
                        && failure.getMessage() != null && failure.getMessage().matches("C2_[A-Z_]+")
                        ? failure.getMessage() : "C2_PRE_SUBMISSION_FAILED";
                try { append("REJECTED", Map.of("code", code)); rejectionCount++; }
                catch (RuntimeException | Error evidence) { failure.addSuppressed(evidence); }
            }
            throw new CollectionIntegrityException("C2_COMMIT_FAILED", failure);
        } finally { inCommit = false; }
    }

    private void pin() {
        String fingerprint = fingerprint(delegate.groupMetadata());
        Set<TopicPartition> current = Set.copyOf(delegate.assignment());
        if (generation != null) {
            if (!generation.equals(fingerprint) || !assignment.equals(current)) reject("C2_GENERATION_CHANGED");
            ledger.pinCommitGeneration(generation);
            return;
        }
        if (current.isEmpty()) reject("C2_ASSIGNMENT_EMPTY");
        for (TopicPartition tp : current) {
            if (!scope.intervals().containsKey(new CollectorDeliveryLedger.Partition(tp.topic(), tp.partition())))
                reject("C2_ASSIGNMENT_SCOPE");
        }
        generation = fingerprint;
        assignment = current;
        ledger.pinCommitGeneration(generation);
        append("GENERATION", Map.of("assignment_count", current.size()));
    }

    private void validateOwnership() {
        if (!generation.equals(fingerprint(delegate.groupMetadata())) || !assignment.equals(Set.copyOf(delegate.assignment())))
            throw new CollectionIntegrityException("C2_GENERATION_CHANGED");
    }

    private String fingerprint(ConsumerGroupMetadata metadata) {
        if (metadata == null || metadata.generationId() < 0) throw new CollectionIntegrityException("C2_GENERATION_INVALID");
        return CanonicalJson.sha256(mapper.writeValueAsString(java.util.List.of(metadata.groupId(),
                metadata.generationId(), metadata.memberId(), metadata.groupInstanceId().orElse("")))
                .getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private void checkConfiguration(Map<?, ?> configuration) {
        Objects.requireNonNull(configuration);
        Object value = configuration.get("enable.auto.commit");
        if (value != null && !String.valueOf(value).equalsIgnoreCase("false"))
            throw new CollectionIntegrityException("C2_AUTO_COMMIT");
    }

    /** Checks the factory template; actual container copies require C1 validation too. */
    private void requireFactoryPolicy() {
        var properties = factory.getContainerProperties();
        if (factory.getConsumerFactory() != installedFactory || !Boolean.FALSE.equals(factory.isBatchListener())
                || properties.getAckMode() != org.springframework.kafka.listener.ContainerProperties.AckMode.MANUAL_IMMEDIATE
                || !properties.isSyncCommits() || properties.isAsyncAcks()
                || properties.getAssignmentCommitOption()
                    != org.springframework.kafka.listener.ContainerProperties.AssignmentCommitOption.NEVER
                || properties.getTransactionManager() != null || properties.getKafkaAwareTransactionManager() != null)
            throw new CollectionIntegrityException("C2_FACTORY_POLICY_CHANGED");
        checkConfiguration(properties.getKafkaConsumerProperties());
        if (installedFactory.isAutoCommit()) throw new CollectionIntegrityException("C2_AUTO_COMMIT");
    }

    private Object reject(String code) {
        CollectionIntegrityException failure = new CollectionIntegrityException(code);
        invalidate(failure);
        try { append("REJECTED", Map.of("code", code)); rejectionCount++; }
        catch (RuntimeException | Error evidence) { failure.addSuppressed(evidence); }
        throw failure;
    }

    private void invalidate(Throwable failure) {
        terminal = true;
        try { ledger.commitFailure(); }
        catch (RuntimeException | Error secondary) { failure.addSuppressed(secondary); }
    }

    private void requireOpen() {
        if (terminal || closed || frozen) throw new CollectionIntegrityException("C2_FENCE_UNAVAILABLE");
    }

    private void createJournal() {
        try {
            if (!journal.isAbsolute() || !journal.normalize().equals(journal)
                    || journal.toString().startsWith("\\\\") || journal.toString().startsWith("//"))
                throw new IOException("path");
            for (Path p = journal.getParent(); p != null; p = p.getParent()) {
                var attrs = Files.readAttributes(p, java.nio.file.attribute.BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (!attrs.isDirectory() || attrs.isSymbolicLink() || attrs.isOther()) throw new IOException("parent");
            }
            Files.createDirectory(journal);
        } catch (IOException failure) { throw new CollectionIntegrityException("C2_JOURNAL_CREATE", failure); }
    }

    private void append(String phase, Map<String, Object> data) {
        if (frozen || sequence >= LIMIT) throw new CollectionIntegrityException("C2_JOURNAL_UNAVAILABLE");
        rootGuard.run();
        Map<String, Object> row = new HashMap<>();
        row.put("schema_version", VERSION); row.put("sequence", sequence + 1);
        row.put("fence_id", id); row.put("record_ref", "c2-record-" + (sequence + 1));
        row.put("collection_run_id", scope.runId().toString()); row.put("scope_sha256", scope.scopeSha256());
        row.put("schema_bundle_sha256", scope.schemaSha256()); row.put("at", clock.instant().toString());
        row.put("phase", phase); row.put("generation_fingerprint", generation); row.put("data", Map.copyOf(data));
        try {
            if (!Files.isDirectory(journal, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(journal)
                    || Files.readAttributes(journal, java.nio.file.attribute.BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).isOther())
                throw new IOException("directory");
            byte[] bytes = (mapper.writeValueAsString(row) + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (bytes.length > 8192) throw new IOException("size");
            String name = String.format(Locale.ROOT, "%06d.json", sequence + 1);
            try (FileChannel channel = FileChannel.open(journal.resolve(name), StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            hashes.put(name, CanonicalJson.sha256(bytes)); sequence++;
        } catch (IOException failure) { throw new CollectionIntegrityException("C2_JOURNAL_WRITE", failure); }
    }

    /** Freezes on every attempt, including failed validation; never repairs originals. */
    public Map<String, byte[]> sealOriginal() {
        synchronized (ledger) {
            if (frozen) throw new CollectionIntegrityException("C2_ALREADY_FROZEN");
            try {
                close();
                frozen = true;
                rootGuard.run();
                if (terminal || !closed || generation == null || calls == 0 || calls != returned || inCommit)
                    throw new IOException("incomplete");
                Map<String, byte[]> originals = new LinkedHashMap<>();
                try (var files = Files.list(journal)) {
                    var paths = files.sorted().toList();
                    if (paths.size() != sequence || hashes.size() != sequence) throw new IOException("count");
                    int intents = 0, results = 0, generations = 0, closures = 0;
                    for (int i = 0; i < paths.size(); i++) {
                        String name = String.format(Locale.ROOT, "%06d.json", i + 1);
                        Path path = paths.get(i);
                        if (!path.getFileName().toString().equals(name) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                                || Files.size(path) > 8192) throw new IOException("identity");
                        byte[] bytes = Files.readAllBytes(path);
                        if (!CanonicalJson.sha256(bytes).equals(hashes.get(name))) throw new IOException("hash");
                        var node = mapper.readTree(bytes);
                        if (node.path("sequence").asInt() != i + 1 || !id.equals(node.path("fence_id").asText())
                                || !VERSION.equals(node.path("schema_version").asText())
                                || !scope.runId().toString().equals(node.path("collection_run_id").asText())
                                || !scope.scopeSha256().equals(node.path("scope_sha256").asText())
                                || !scope.schemaSha256().equals(node.path("schema_bundle_sha256").asText())
                                || !generation.equals(node.path("generation_fingerprint").asText())) throw new IOException("binding");
                        switch (node.path("phase").asText()) {
                            case "GENERATION" -> { if (i != 0 || ++generations != 1) throw new IOException("generation"); }
                            case "COMMIT_INTENT" -> {
                                if (generations != 1 || intents != results || closures != 0
                                        || node.path("data").path("call_sequence").asInt() != ++intents) throw new IOException("intent");
                            }
                            case "CALL_RETURNED" -> {
                                if (intents != results + 1 || node.path("data").path("call_sequence").asInt() != ++results)
                                    throw new IOException("result");
                                var prior = mapper.readTree(originals.get(String.format(Locale.ROOT, "%06d.json", i)));
                                for (String key : java.util.List.of("call_sequence", "topic", "partition", "next_offset", "broker_state"))
                                    if (!node.path("data").path(key).equals(prior.path("data").path(key))) throw new IOException("call binding");
                            }
                            case "CLOSED" -> { if (i != sequence - 1 || ++closures != 1) throw new IOException("closed"); }
                            default -> throw new IOException("negative");
                        }
                        originals.put(name, bytes);
                    }
                    if (intents != calls || results != returned || generations != 1 || closures != 1) throw new IOException("totals");
                }
                return java.util.Collections.unmodifiableMap(originals);
            } catch (IOException | RuntimeException | Error failure) {
                frozen = true;
                invalidate(failure);
                throw new CollectionIntegrityException("C2_ORIGINAL_INVALID", failure);
            }
        }
    }

    @Override public void close() {
        synchronized (ledger) {
            if (closed || frozen) return;
            closed = true;
            try {
                // Trust boundary: the injected factory must truthfully disable auto-commit.
                // Normalize every close overload (including CloseOptions) to this bound.
                if (delegate != null) delegate.close(java.time.Duration.ofSeconds(5));
                append("CLOSED", Map.of("broker_state", "UNVERIFIED"));
            } catch (RuntimeException | Error failure) {
                invalidate(failure);
                throw new CollectionIntegrityException("C2_CLOSE_FAILED", failure);
            }
        }
    }

    private static Object invoke(Object target, Method method, Object[] args) throws Throwable {
        try { return method.invoke(target, args); }
        catch (InvocationTargetException failure) { throw failure.getCause(); }
    }

    private static Object objectCall(Object proxy, Method method, Object[] args) {
        return switch (method.getName()) {
            case "equals" -> proxy == args[0];
            case "hashCode" -> System.identityHashCode(proxy);
            case "toString" -> "CollectorCommitFence[RESTRICTED]";
            default -> throw new CollectionIntegrityException("C2_OBJECT_API");
        };
    }
}
