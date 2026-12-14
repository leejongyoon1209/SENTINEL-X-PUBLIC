package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.util.concurrent.atomic.AtomicLong;
import org.springframework.stereotype.Component;

@Component
final class SystemResourceSamplerEvidence {
    private final AtomicLong attempts = new AtomicLong();
    private final AtomicLong successful = new AtomicLong();
    private final AtomicLong partial = new AtomicLong();
    private final AtomicLong failed = new AtomicLong();
    private final AtomicLong overlapPrevented = new AtomicLong();
    private final AtomicLong persistenceFailed = new AtomicLong();
    void attempt() { attempts.incrementAndGet(); }
    void success() { successful.incrementAndGet(); }
    void partial() { partial.incrementAndGet(); }
    void failed() { failed.incrementAndGet(); }
    void overlapPrevented() { overlapPrevented.incrementAndGet(); }
    void persistenceFailed() { persistenceFailed.incrementAndGet(); }
    Snapshot snapshot() { return new Snapshot(attempts.get(), successful.get(), partial.get(), failed.get(),
            overlapPrevented.get(), persistenceFailed.get()); }
    record Snapshot(long sampleAttempts, long successfulObservations, long partialObservations,
                    long failedObservations, long overlapPrevented, long persistenceFailures) {}
}
