package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** Sends non-sensitive source facts to the owner-provisioned, separately writable observer. */
public final class SourceOpportunityTap {
    public enum Source { AUTH, HTTP_REQUEST, HTTP_RESPONSE, APPLICATION, DATABASE, SYSTEM_RESOURCE }
    public enum Outcome { BOUND, FAILED, MISSED, INTERRUPTED, PARTIAL }

    @FunctionalInterface
    interface Recorder {
        void force(String row) throws IOException;
    }

    private final UUID run;
    private final Recorder recorder;
    private boolean healthy = true;

    private SourceOpportunityTap(UUID run, Recorder recorder) {
        this.run = Objects.requireNonNull(run);
        this.recorder = Objects.requireNonNull(recorder);
    }

    public static SourceOpportunityTap connect(UUID run, Path socketPath) {
        if (!socketPath.isAbsolute() || !socketPath.normalize().equals(socketPath))
            throw new IllegalArgumentException("OPPORTUNITY_SOCKET_PATH");
        var address = UnixDomainSocketAddress.of(socketPath);
        return withRecorder(run, row -> send(address, row));
    }

    static SourceOpportunityTap withRecorder(UUID run, Recorder recorder) {
        return new SourceOpportunityTap(run, recorder);
    }

    boolean forRun(UUID id) { return run.equals(id); }

    public synchronized boolean healthy() { return healthy; }

    public Receipt open(Source source, Instant at) {
        var receipt = new Receipt(this, source, UUID.randomUUID());
        if (!write(receipt, "OPEN", at, "-", "-"))
            return Receipt.NONE;
        return receipt;
    }

    private synchronized boolean write(Receipt receipt, String state, Instant at, String event, String wire) {
        if (!healthy) return false;
        try {
            recorder.force(String.join("\t", run.toString(), receipt.source.name(),
                    receipt.id.toString(), state, Objects.requireNonNull(at).toString(), event, wire) + "\n");
            return true;
        } catch (IOException | RuntimeException failure) {
            // No retried append after an ambiguous acknowledgement. Research sealing fails
            // closed, while instrumented application transactions keep their own behavior.
            healthy = false;
            return false;
        }
    }

    public static final class Receipt {
        public static final Receipt NONE = new Receipt(null, null, null);
        private final SourceOpportunityTap tap;
        private final Source source;
        private final UUID id;
        private boolean terminal;

        private Receipt(SourceOpportunityTap tap, Source source, UUID id) {
            this.tap = tap;
            this.source = source;
            this.id = id;
        }

        public void bound(Instant at, UUID event, String payload) {
            if (tap == null) return;
            finish(Outcome.BOUND, at, Objects.requireNonNull(event).toString(),
                    sha256(payload));
        }

        public void bound(Instant at, UUID event) {
            if (tap == null) return;
            finish(Outcome.BOUND, at, Objects.requireNonNull(event).toString(), "-");
        }

        /** A persisted resource event with unavailable metrics retains its identity. */
        public void partial(Instant at, UUID event) {
            if (tap == null) return;
            if (source != Source.SYSTEM_RESOURCE) throw new IllegalArgumentException("OPPORTUNITY_PARTIAL_RESOURCE");
            finish(Outcome.PARTIAL, at, Objects.requireNonNull(event).toString(), "-");
        }

        public void incomplete(Outcome outcome, Instant at) {
            if (outcome == Outcome.BOUND) throw new IllegalArgumentException("OPPORTUNITY_TERMINAL");
            finish(outcome, at, "-", "-");
        }

        private synchronized void finish(Outcome outcome, Instant at, String event, String wire) {
            if (tap == null || terminal) return;
            terminal = true;
            tap.write(this, outcome.name(), at, event, wire);
        }

        private static String sha256(String value) {
            try {
                return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                        .digest(value.getBytes(StandardCharsets.UTF_8)));
            } catch (NoSuchAlgorithmException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
    }

    private static void send(UnixDomainSocketAddress address, String row) throws IOException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(250);
        try (var selector = Selector.open(); var socket = SocketChannel.open(StandardProtocolFamily.UNIX)) {
            socket.configureBlocking(false);
            var key = socket.register(selector, SelectionKey.OP_CONNECT);
            if (!socket.connect(address)) {
                while (!socket.finishConnect()) await(selector, key, SelectionKey.OP_CONNECT, deadline);
            }
            var data = ByteBuffer.wrap(row.getBytes(StandardCharsets.US_ASCII));
            while (data.hasRemaining()) {
                if (socket.write(data) == 0) await(selector, key, SelectionKey.OP_WRITE, deadline);
            }
            var ack = ByteBuffer.allocate(1);
            while (ack.hasRemaining()) {
                int n = socket.read(ack);
                if (n < 0) throw new IOException("OPPORTUNITY_ACK_MISSING");
                if (n == 0) await(selector, key, SelectionKey.OP_READ, deadline);
            }
            if (ack.get(0) != 'K') throw new IOException("OPPORTUNITY_REJECTED");
        }
    }

    private static void await(Selector selector, SelectionKey key, int op, long deadline) throws IOException {
        key.interestOps(op);
        long nanos = deadline - System.nanoTime();
        if (nanos <= 0) throw new IOException("OPPORTUNITY_TIMEOUT");
        selector.select(Math.max(1, TimeUnit.NANOSECONDS.toMillis(nanos)));
        selector.selectedKeys().clear();
        if (Thread.currentThread().isInterrupted()) throw new IOException("OPPORTUNITY_INTERRUPTED");
    }
}
