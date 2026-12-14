package io.sentinelx.collector.telemetry;

import java.util.Map;
import org.apache.kafka.common.ClusterResource;
import org.apache.kafka.common.ClusterResourceListener;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.serialization.Deserializer;

/** Kafka registers this supported metadata callback for both fixed deserializers.
 * The Admin precheck is not substituted for the consumer's own cluster identity.
 */
public final class CaptureBytesDeserializer implements Deserializer<byte[]>,ClusterResourceListener {
    static final String EXPECTED_CLUSTER="finite.capture.cluster.id";
    private String expected;
    private volatile String observed;
    @Override public void configure(Map<String,?> config,boolean isKey) {
        Object value=config.get(EXPECTED_CLUSTER);
        if(!(value instanceof String id) || !id.matches("[A-Za-z0-9_-]{1,80}"))
            throw new SerializationException("CAPTURE_CLUSTER_BINDING");
        expected=(String)value;
    }
    @Override public void onUpdate(ClusterResource resource) {observed=resource.clusterId();}
    @Override public byte[] deserialize(String topic,byte[] bytes) {
        if(expected==null || !expected.equals(observed))throw new SerializationException("CAPTURE_CLUSTER_BINDING");
        return bytes;
    }
}
