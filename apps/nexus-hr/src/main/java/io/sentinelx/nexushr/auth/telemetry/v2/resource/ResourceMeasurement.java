package io.sentinelx.nexushr.auth.telemetry.v2.resource;

record ResourceMeasurement(
        Metric<Double> cpuRatio,
        Metric<Long> heapUsedBytes,
        Metric<Long> heapCapacityBytes,
        Metric<Long> activeRequests,
        Metric<Long> workerBusy,
        Metric<Long> workerCapacity,
        Metric<Long> dbPoolActive,
        Metric<Long> dbPoolCapacity,
        Metric<Long> dbPoolPending,
        Metric<Long> queueDepth,
        Metric<Long> queueCapacity,
        Metric<Long> activeConnections) {
    enum Availability { OBSERVED, NOT_INSTRUMENTED, NOT_APPLICABLE, FAILED_COLLECTION, UNKNOWN }
    record Metric<T>(T value, Availability availability) {
        Metric {
            if (availability == Availability.OBSERVED && value == null)
                throw new IllegalArgumentException("observed metric requires a value");
            if (availability != Availability.OBSERVED && value != null)
                throw new IllegalArgumentException("unavailable metric cannot carry a value");
        }
        static <T> Metric<T> observed(T value) { return new Metric<>(value, Availability.OBSERVED); }
        static <T> Metric<T> unavailable(Availability availability) { return new Metric<>(null, availability); }
    }

    static ResourceMeasurement failed() {
        var failedRatio = Metric.<Double>unavailable(Availability.FAILED_COLLECTION);
        var failedCount = Metric.<Long>unavailable(Availability.FAILED_COLLECTION);
        return new ResourceMeasurement(failedRatio, failedCount, failedCount, failedCount, failedCount, failedCount,
                failedCount, failedCount, failedCount, failedCount, failedCount, failedCount);
    }

    boolean anyObserved() {
        return java.util.stream.Stream.of(cpuRatio, heapUsedBytes, heapCapacityBytes, activeRequests,
                workerBusy, workerCapacity, dbPoolActive, dbPoolCapacity, dbPoolPending,
                queueDepth, queueCapacity, activeConnections)
                .anyMatch(metric -> metric.availability() == Availability.OBSERVED);
    }

    boolean allObservedOrNotApplicable() {
        return java.util.stream.Stream.of(cpuRatio, heapUsedBytes, heapCapacityBytes, activeRequests,
                workerBusy, workerCapacity, dbPoolActive, dbPoolCapacity, dbPoolPending,
                queueDepth, queueCapacity, activeConnections)
                .allMatch(metric -> metric.availability() == Availability.OBSERVED
                        || metric.availability() == Availability.NOT_APPLICABLE);
    }
}
