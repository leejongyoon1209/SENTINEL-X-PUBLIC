package io.sentinelx.collector.telemetry;

import java.time.Duration;
import java.util.Collection;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.common.TopicPartition;

/** Capability separation: capture algorithm cannot subscribe, ACK, commit or alter offsets. */
interface KafkaCaptureInput extends AutoCloseable {
    // Operational cold-start allowance, not a scientific cadence or authority lifetime.
    int IDENTITY_MILLIS=5000;
    int ADMIN_REQUEST_MILLIS=4000;
    void assign(Collection<TopicPartition> partitions);
    void seek(TopicPartition partition,long offset);
    ConsumerRecords<byte[],byte[]> poll(Duration duration);
    Set<TopicPartition> assignment();
    Set<String> subscription();
    Map<TopicPartition,Long> beginnings(Collection<TopicPartition> partitions,Duration timeout);
    Map<TopicPartition,Long> ends(Collection<TopicPartition> partitions,Duration timeout);
    void pause(Collection<TopicPartition> partitions);
    void wakeup();
    void close();

    static Map<String,Object> configuration(FiniteCaptureScope scope,Map<String,Object> supplied) {
        // No arbitrary interceptors/deserializers/group/transaction callbacks or admin configuration.
        var allowed=Set.of("bootstrap.servers","security.protocol","ssl.truststore.location","ssl.truststore.password",
                "ssl.keystore.location","ssl.keystore.password","ssl.key.password","ssl.truststore.type","ssl.keystore.type");
        if(!allowed.containsAll(supplied.keySet()) || !scope.bootstrapServers().equals(supplied.get("bootstrap.servers"))
                || !"SSL".equals(supplied.get("security.protocol")))
            throw new CollectionIntegrityException("CAPTURE_CLIENT_CONFIGURATION");
        var p=new java.util.HashMap<String,Object>(supplied);
        p.put("enable.auto.commit",false);p.put("auto.offset.reset","none");p.put("group.protocol","classic");
        p.put("key.deserializer",CaptureBytesDeserializer.class);p.put("value.deserializer",CaptureBytesDeserializer.class);
        p.put(CaptureBytesDeserializer.EXPECTED_CLUSTER,scope.clusterId());
        p.put("ssl.endpoint.identification.algorithm","https");p.put("allow.auto.create.topics",false);
        // Stop/pause at each finite boundary before another buffered delivery. A large
        // poll must not spend the whole wire budget on one partition's later backlog.
        p.put("max.poll.records",1);
        p.put("fetch.max.bytes",(int)scope.maxBytes());p.put("max.partition.fetch.bytes",scope.maxRecordBytes());
        p.put("request.timeout.ms",1000);p.put("default.api.timeout.ms",1000);
        p.put("isolation.level","read_committed");
        return Map.copyOf(p);
    }
    static KafkaCaptureInput open(FiniteCaptureScope scope,Map<String,Object> supplied,Duration budget) {
        return open(scope,supplied,budget,()->{});
    }
    static KafkaCaptureInput open(FiniteCaptureScope scope,Map<String,Object> supplied,Duration budget,Runnable authorityCheck) {
        return open(scope,supplied,budget,Admin::create,
            config->wrap(new KafkaConsumer<byte[],byte[]>(config),Duration.ofMillis(scope.closeMillis())),
            System::nanoTime,authorityCheck);
    }
    @FunctionalInterface interface AdminFactory {Admin create(Map<String,Object> config);}
    @FunctionalInterface interface ConsumerFactory {KafkaCaptureInput create(Map<String,Object> config);}
    static KafkaCaptureInput open(FiniteCaptureScope scope,Map<String,Object> supplied,Duration budget,
            AdminFactory admins,ConsumerFactory consumers,java.util.function.LongSupplier nanos,Runnable authorityCheck) {
        long started=nanos.getAsLong(),limit=budget.toNanos(),deadline=started+limit;
        CaptureIdentityDiagnostic.Phase phase=CaptureIdentityDiagnostic.Phase.CONFIGURATION;
        Admin admin=null;RuntimeException primary=null;
        try {
        var config=configuration(scope,supplied);
        var adminConfig=new java.util.HashMap<String,Object>(supplied);
        adminConfig.put("ssl.endpoint.identification.algorithm","https");
        adminConfig.put("request.timeout.ms",ADMIN_REQUEST_MILLIS);
        adminConfig.put("default.api.timeout.ms",IDENTITY_MILLIS);
        // Only descriptive operations, never group-offset mutation or topic creation.
            phase=CaptureIdentityDiagnostic.Phase.AUTHORITY;authorityCheck.run();
            phase=CaptureIdentityDiagnostic.Phase.ADMIN_CREATE;timeLeft(deadline,nanos);admin=admins.create(Map.copyOf(adminConfig));
            phase=CaptureIdentityDiagnostic.Phase.AUTHORITY;authorityCheck.run();
            phase=CaptureIdentityDiagnostic.Phase.CLUSTER;
            timeLeft(deadline,nanos);
            var clusterFuture=admin.describeCluster().clusterId();
            String cluster=awaitIdentity(clusterFuture,deadline,started,limit,nanos,authorityCheck);
            if(cluster==null || cluster.isBlank())throw identityFailure("CAPTURE_CLUSTER_BINDING",null,phase,
                CaptureIdentityDiagnostic.Category.MISSING_IDENTITY,nanos.getAsLong()-started,limit);
            if(!scope.clusterId().equals(cluster))throw identityFailure("CAPTURE_CLUSTER_BINDING",null,phase,
                CaptureIdentityDiagnostic.Category.IDENTITY_MISMATCH,nanos.getAsLong()-started,limit);
            phase=CaptureIdentityDiagnostic.Phase.AUTHORITY;authorityCheck.run();
            phase=CaptureIdentityDiagnostic.Phase.TOPICS;
            var topics=scope.ranges().stream().map(FiniteCaptureScope.Range::topic).distinct().toList();
            timeLeft(deadline,nanos);
            var topicFuture=admin.describeTopics(topics).allTopicNames();
            var metadata=awaitIdentity(topicFuture,deadline,started,limit,nanos,authorityCheck);
            for(var r:scope.ranges()) {
                var topic=metadata==null?null:metadata.get(r.topic());
                if(topic==null || topic.topicId()==null || !topic.topicId().toString().equals(r.topicId())
                        || topic.partitions().stream().noneMatch(p->p.partition()==r.partition()))
                    throw identityFailure("CAPTURE_TOPIC_ID_BINDING",null,phase,
                        topic==null?CaptureIdentityDiagnostic.Category.MISSING_IDENTITY:CaptureIdentityDiagnostic.Category.IDENTITY_MISMATCH,
                        nanos.getAsLong()-started,limit);
            }
            phase=CaptureIdentityDiagnostic.Phase.AUTHORITY;authorityCheck.run();
            timeLeft(deadline,nanos);
            phase=CaptureIdentityDiagnostic.Phase.ADMIN_CLOSE;
            var closing=admin;admin=null;closing.close(Duration.ofMillis(scope.closeMillis()));
            phase=CaptureIdentityDiagnostic.Phase.AUTHORITY;authorityCheck.run();
            timeLeft(deadline,nanos);
            phase=CaptureIdentityDiagnostic.Phase.CONSUMER_CREATE;
            return consumers.create(config);
        } catch(InterruptedException error) {
            Thread.currentThread().interrupt();
            primary=identityFailure("CAPTURE_INTERRUPTED",error,phase,CaptureIdentityDiagnostic.Category.INTERRUPTED,nanos.getAsLong()-started,limit);
            throw primary;
        } catch(java.util.concurrent.ExecutionException|java.util.concurrent.TimeoutException|RuntimeException error) {
            if(error instanceof CollectionIntegrityException known && known.identityDiagnostic()!=null)primary=known;
            else primary=identityFailure(error instanceof CollectionIntegrityException known && known.getMessage()!=null
                && known.getMessage().matches("CAPTURE_[A-Z_]+")?known.getMessage():phase==CaptureIdentityDiagnostic.Phase.CONSUMER_CREATE?"CAPTURE_CONSUMER_CREATION_FAILED":
                phase==CaptureIdentityDiagnostic.Phase.AUTHORITY?"CAPTURE_AUTHORITY_REJECTED":
                phase==CaptureIdentityDiagnostic.Phase.CONFIGURATION?"CAPTURE_CLIENT_CONFIGURATION":"CAPTURE_BROKER_IDENTITY_UNKNOWN",error,phase,
                phase==CaptureIdentityDiagnostic.Phase.AUTHORITY?CaptureIdentityDiagnostic.Category.AUTHORITY_REJECTED:
                phase==CaptureIdentityDiagnostic.Phase.CONFIGURATION?CaptureIdentityDiagnostic.Category.CONFIGURATION:CaptureIdentityDiagnostic.classify(error),nanos.getAsLong()-started,limit);
            throw primary;
        } finally {
            if(admin!=null)try {admin.close(Duration.ofMillis(scope.closeMillis()));}
            catch(RuntimeException closeError) {
                var safe=identityFailure("CAPTURE_BROKER_IDENTITY_UNKNOWN",closeError,CaptureIdentityDiagnostic.Phase.ADMIN_CLOSE,
                    CaptureIdentityDiagnostic.classify(closeError),nanos.getAsLong()-started,limit);
                if(primary!=null)primary.addSuppressed(safe);else throw safe;
            }
        }
    }
    private static CollectionIntegrityException identityFailure(String code,Throwable cause,CaptureIdentityDiagnostic.Phase phase,
            CaptureIdentityDiagnostic.Category category,long elapsed,long budget) {
        return new CollectionIntegrityException(code,cause,new CaptureIdentityDiagnostic(phase,category,elapsed,budget));
    }
    private static long timeLeft(long deadline,java.util.function.LongSupplier nanos) throws java.util.concurrent.TimeoutException {
        long remaining=deadline-nanos.getAsLong();
        if(remaining<=0)throw new java.util.concurrent.TimeoutException("CAPTURE_IDENTITY_DEADLINE");
        return remaining;
    }
    private static <T> T awaitIdentity(org.apache.kafka.common.KafkaFuture<T> future,long deadline,long started,long limit,
            java.util.function.LongSupplier nanos,Runnable authorityCheck)
            throws InterruptedException,java.util.concurrent.ExecutionException,java.util.concurrent.TimeoutException {
        // Waiting is not authority. Recheck at most every 100ms; never retry the Admin request.
        // Also check completed futures so an expiry cannot be hidden by a fast response.
        while(true) {
            checkWaitingAuthority(authorityCheck,nanos,started,limit);
            long left=timeLeft(deadline,nanos);
            try {
                T value=future.get(Math.min(left,100_000_000L),TimeUnit.NANOSECONDS);
                checkWaitingAuthority(authorityCheck,nanos,started,limit);timeLeft(deadline,nanos);return value;
            } catch(java.util.concurrent.TimeoutException timeout) {
                checkWaitingAuthority(authorityCheck,nanos,started,limit);timeLeft(deadline,nanos);
                if(left<=100_000_000L)throw timeout;
            }
        }
    }
    private static void checkWaitingAuthority(Runnable check,java.util.function.LongSupplier nanos,long started,long limit) {
        try {check.run();}
        catch(RuntimeException error) {
            throw identityFailure("CAPTURE_AUTHORITY_REJECTED",error,CaptureIdentityDiagnostic.Phase.AUTHORITY,
                CaptureIdentityDiagnostic.Category.AUTHORITY_REJECTED,nanos.getAsLong()-started,limit);
        }
    }
    static KafkaCaptureInput wrap(Consumer<byte[],byte[]> consumer,Duration closeTimeout) {
        return new KafkaCaptureInput() {
            public void assign(Collection<TopicPartition> p) {consumer.assign(p);}
            public void seek(TopicPartition p,long o) {consumer.seek(p,o);}
            public ConsumerRecords<byte[],byte[]> poll(Duration d) {return consumer.poll(d);}
            public Set<TopicPartition> assignment() {return consumer.assignment();}
            public Set<String> subscription() {return consumer.subscription();}
            public Map<TopicPartition,Long> beginnings(Collection<TopicPartition> p,Duration d) {return consumer.beginningOffsets(p,d);}
            public Map<TopicPartition,Long> ends(Collection<TopicPartition> p,Duration d) {return consumer.endOffsets(p,d);}
            public void pause(Collection<TopicPartition> p) {consumer.pause(p);}
            public void wakeup() {consumer.wakeup();}
            public void close() {consumer.close(closeTimeout);}
        };
    }
}
