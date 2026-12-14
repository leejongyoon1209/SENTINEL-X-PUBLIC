package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import com.zaxxer.hikari.HikariDataSource;
import java.lang.management.ManagementFactory;
import javax.sql.DataSource;
import org.springframework.stereotype.Component;

@Component
final class JvmResourceMeasurementProvider implements ResourceMeasurementProvider {
    private final DataSource dataSource;

    JvmResourceMeasurementProvider(DataSource dataSource) { this.dataSource = dataSource; }

    @Override
    public ResourceMeasurement measure() {
        var cpu = cpu();
        var memory = memory();
        var pool = pool();
        var notInstrumented = ResourceMeasurement.Metric.<Long>unavailable(
                ResourceMeasurement.Availability.NOT_INSTRUMENTED);
        var notApplicable = ResourceMeasurement.Metric.<Long>unavailable(
                ResourceMeasurement.Availability.NOT_APPLICABLE);
        return new ResourceMeasurement(cpu, memory.used(), memory.capacity(),
                notInstrumented, notInstrumented, notInstrumented,
                pool.active(), pool.capacity(), pool.pending(),
                notApplicable, notApplicable, notInstrumented);
    }

    private ResourceMeasurement.Metric<Double> cpu() {
        var bean = ManagementFactory.getOperatingSystemMXBean();
        if (!(bean instanceof com.sun.management.OperatingSystemMXBean extended))
            return ResourceMeasurement.Metric.unavailable(ResourceMeasurement.Availability.NOT_INSTRUMENTED);
        double value = extended.getProcessCpuLoad();
        if (!Double.isFinite(value) || value < 0.0 || value > 1.0)
            return ResourceMeasurement.Metric.unavailable(ResourceMeasurement.Availability.FAILED_COLLECTION);
        return ResourceMeasurement.Metric.observed(value);
    }

    private Memory memory() {
        try {
            var usage = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
            if (usage.getUsed() < 0 || usage.getMax() <= 0 || usage.getUsed() > usage.getMax())
                return Memory.failed();
            return new Memory(ResourceMeasurement.Metric.observed(usage.getUsed()),
                    ResourceMeasurement.Metric.observed(usage.getMax()));
        } catch (RuntimeException exception) {
            return Memory.failed();
        }
    }

    private Pool pool() {
        try {
            HikariDataSource hikari = dataSource.unwrap(HikariDataSource.class);
            var bean = hikari.getHikariPoolMXBean();
            if (bean == null || bean.getActiveConnections() < 0 || bean.getTotalConnections() < 0
                    || bean.getThreadsAwaitingConnection() < 0 || hikari.getMaximumPoolSize() < 1)
                return Pool.failed();
            return new Pool(ResourceMeasurement.Metric.observed((long) bean.getActiveConnections()),
                    ResourceMeasurement.Metric.observed((long) hikari.getMaximumPoolSize()),
                    ResourceMeasurement.Metric.observed((long) bean.getThreadsAwaitingConnection()));
        } catch (Exception exception) {
            return Pool.notInstrumented();
        }
    }

    private record Memory(ResourceMeasurement.Metric<Long> used, ResourceMeasurement.Metric<Long> capacity) {
        static Memory failed() {
            var metric = ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.FAILED_COLLECTION);
            return new Memory(metric, metric);
        }
    }
    private record Pool(ResourceMeasurement.Metric<Long> active, ResourceMeasurement.Metric<Long> capacity,
                        ResourceMeasurement.Metric<Long> pending) {
        static Pool failed() {
            var metric = ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.FAILED_COLLECTION);
            return new Pool(metric, metric, metric);
        }
        static Pool notInstrumented() {
            var metric = ResourceMeasurement.Metric.<Long>unavailable(ResourceMeasurement.Availability.NOT_INSTRUMENTED);
            return new Pool(metric, metric, metric);
        }
    }
}
