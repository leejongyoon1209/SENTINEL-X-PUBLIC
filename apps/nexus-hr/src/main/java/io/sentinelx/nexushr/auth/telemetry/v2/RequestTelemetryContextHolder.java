package io.sentinelx.nexushr.auth.telemetry.v2;

import java.util.Optional;

public final class RequestTelemetryContextHolder {
    private static final ThreadLocal<RequestTelemetryContext> CURRENT = new ThreadLocal<>();

    private RequestTelemetryContextHolder() {}

    public static Optional<RequestTelemetryContext> current() {
        return Optional.ofNullable(CURRENT.get());
    }

    public static Scope open(RequestTelemetryContext context) {
        RequestTelemetryContext previous = CURRENT.get();
        if (previous != null && previous != context) {
            throw new IllegalStateException("a different request telemetry context is already bound");
        }
        CURRENT.set(context);
        return new Scope(previous);
    }

    public static final class Scope implements AutoCloseable {
        private final RequestTelemetryContext previous;
        private boolean closed;

        private Scope(RequestTelemetryContext previous) {
            this.previous = previous;
        }

        @Override
        public void close() {
            if (closed) return;
            if (previous == null) CURRENT.remove(); else CURRENT.set(previous);
            closed = true;
        }
    }
}
