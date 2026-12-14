package io.sentinelx.nexushr.auth.telemetry.v2;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;

class RequestTelemetryContextHolderTests {
    @Test
    void pooledThreadDoesNotInheritPreviousRequestAfterNormalOrExceptionPath() throws Exception {
        var executor = Executors.newSingleThreadExecutor();
        try {
            RequestTelemetryContext first = context("1".repeat(32));
            assertThat(executor.submit(() -> {
                try (var ignored = RequestTelemetryContextHolder.open(first)) {
                    return RequestTelemetryContextHolder.current().orElseThrow().requestId();
                }
            }).get()).isEqualTo(first.requestId());
            assertThat(executor.submit(() -> RequestTelemetryContextHolder.current().isEmpty()).get()).isTrue();

            executor.submit(() -> {
                assertThatThrownBy(() -> {
                    try (var ignored = RequestTelemetryContextHolder.open(context("2".repeat(32)))) {
                        throw new IllegalStateException("synthetic failure");
                    }
                }).isInstanceOf(IllegalStateException.class);
            }).get();
            assertThat(executor.submit(() -> RequestTelemetryContextHolder.current().isEmpty()).get()).isTrue();
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void unpropagatedAsyncAndBackgroundWorkSeeNoRequestContext() throws Exception {
        RequestTelemetryContext current = context("3".repeat(32));
        var executor = Executors.newSingleThreadExecutor();
        try (var ignored = RequestTelemetryContextHolder.open(current)) {
            assertThat(RequestTelemetryContextHolder.current()).contains(current);
            assertThat(executor.submit(() -> RequestTelemetryContextHolder.current().isEmpty()).get()).isTrue();
            try (var nested = RequestTelemetryContextHolder.open(current)) {
                assertThat(RequestTelemetryContextHolder.current()).contains(current);
            }
            assertThat(RequestTelemetryContextHolder.current()).contains(current);
        } finally {
            executor.shutdownNow();
        }
        assertThat(RequestTelemetryContextHolder.current()).isEmpty();
    }

    private static RequestTelemetryContext context(String requestId) {
        return new RequestTelemetryContext(requestId, RequestIdOrigin.APPLICATION_GENERATED,
                Instant.parse("2026-10-01T00:00:00Z"), "nexus-hr");
    }
}
