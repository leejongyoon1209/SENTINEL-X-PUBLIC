package io.sentinelx.collector.telemetry;

import java.lang.reflect.*;
import java.time.*;
import java.util.*;
import org.apache.kafka.clients.consumer.*;
import org.apache.kafka.common.TopicPartition;

/** R2-only classic subscribe bootstrap. Old LocalCollectorProbe.wrap overloads remain strict. */
final class R2SubscribedConsumer implements InvocationHandler {
    private final Consumer<?,?> original;
    private final R2CollectorRuntime runtime;
    private final String id=UUID.randomUUID().toString();
    private boolean subscribed,assigned,polling,returned,initialized,closed;
    private Instant started;
    private boolean polled,closeReported;
    private long lastPoll;
    private R2SubscribedConsumer(Consumer<?,?> original,R2CollectorRuntime runtime) {this.original=original;this.runtime=runtime;}
    @SuppressWarnings("unchecked")
    static <K,V> Consumer<K,V> wrap(Consumer<K,V> original,R2CollectorRuntime runtime) {
        return (Consumer<K,V>)Proxy.newProxyInstance(Consumer.class.getClassLoader(),new Class<?>[]{Consumer.class},
                new R2SubscribedConsumer(original,runtime));
    }
    private Object nativeCall(Method method,Object[] args) throws Throwable {
        try {return method.invoke(original,args);}catch(InvocationTargetException ex){throw ex.getCause();}
    }
    @Override public Object invoke(Object proxy,Method method,Object[] args) throws Throwable {
        String name=method.getName();
        if(name.equals("close")||name.equals("unsubscribe")) {
            // Always release the real consumer, including when evidence is already terminal.
            Throwable failure=null;
            try {if(!closed){if(returned)finish();
                if(!initialized)throw new CollectionIntegrityException("R2_INITIALIZATION_CLOSED");}}
            catch(RuntimeException ex){failure=ex;fail(ex);}
            closed=true;
            try {
                Object value=nativeCall(method,args);
                if(failure!=null)throw failure;
                if(!closeReported&&name.equals("close")) {
                    runtime.consumerClosed(id);closeReported=true;
                }
                return value;
            }
            catch(Throwable ex){
                if(failure!=null&&ex!=failure){failure.addSuppressed(ex);throw failure;}
                if(failure==null)fail(ex);
                throw ex;
            }
        }
        boolean stoppedBeforePoll=false;
        try {
            if(name.equals("subscribe")) {
                if(closed||subscribed||args.length!=2||!(args[0] instanceof Collection<?> topics)
                        ||!(args[1] instanceof ConsumerRebalanceListener listener))throw new CollectionIntegrityException("R2_SUBSCRIBE_ONCE_REQUIRED");
                var selected=new HashSet<String>();for(Object topic:topics) {
                    if(!(topic instanceof String s)||!selected.add(s))throw new CollectionIntegrityException("R2_SUBSCRIPTION");
                }
                runtime.subscribe(id,selected);subscribed=true;
                return nativeCall(method,new Object[]{args[0],callbacks(listener)});
            }
            if(Set.of("assign","seek","seekToBeginning","seekToEnd","commitAsync","enforceRebalance").contains(name))
                throw new CollectionIntegrityException("R2_UNSUPPORTED_MUTATION");
            if(name.equals("commitSync")&&(!returned||closed||!runtime.b2.available()))
                throw new CollectionIntegrityException("R2_COMMIT_OUTSIDE_POLL");
            if(!name.equals("poll"))return nativeCall(method,args);
            if(closed||!subscribed||args.length!=1||!(args[0] instanceof Duration))
                throw new CollectionIntegrityException("R2_SUBSCRIBED_DURATION_POLL_REQUIRED");
            if(returned) {
                finish();
                if(!initialized){runtime.ready(id);initialized=true;}
            }
            if(!runtime.awaitPoll(id,polled,lastPoll)||!runtime.reservePoll(id)) {
                runtime.awaitRegistryStop();
                stoppedBeforePoll=true;
                throw new org.apache.kafka.common.errors.WakeupException();
            }
            if(!initialized)runtime.requireInitializing();
            started=runtime.clock.instant();
            if(assigned)runtime.b2.begin(id,LocalCollectorProbe.ownership(original),LocalCollectorProbe.positions(original),runtime.context(started,false));
            polling=true;
            lastPoll=runtime.nanoTime();polled=true;
            Object result=nativeCall(method,args);
            Instant receivedAt=runtime.clock.instant(); // BEFORE position/endOffsets, IO, barrier or listener work.
            polling=false;
            var records=(ConsumerRecords<?,?>)result;
            if(!initialized)runtime.retainInitialization(id,receivedAt,records);
            if(!assigned) {
                if(!records.isEmpty()||!original.assignment().isEmpty())throw new CollectionIntegrityException("R2_MISSING_ASSIGNMENT_CALLBACK");
                runtime.releasePoll(id);
                runtime.requireInitializing();return result; // Exact empty result; never a finite/empty-Source receipt.
            }
            LocalCollectorProbe.returned(original,runtime.clock,runtime.evidence,runtime.b2,id,started,records,receivedAt);
            returned=true;return result; // The very same records, all handled by the existing listeners.
        } catch(Throwable failure) {if(!stoppedBeforePoll)fail(failure);throw failure;}
        finally {if(name.equals("poll"))polling=false;}
    }
    private void finish() {
        runtime.b2.finish(id);
        runtime.releasePoll(id);
        returned=false;
    }

    private ConsumerRebalanceListener callbacks(ConsumerRebalanceListener delegate) {
        return new ConsumerRebalanceListener() {
            @Override public void onPartitionsAssigned(Collection<TopicPartition> partitions) {
                if(!polling||assigned||closed)throw new CollectionIntegrityException("R2_REASSIGNMENT_FORBIDDEN");
                delegate.onPartitionsAssigned(partitions);
                var expected=runtime.expected(id);
                if(!expected.equals(Set.copyOf(partitions))||!expected.equals(original.assignment()))
                    throw new CollectionIntegrityException("R2_ASSIGNMENT_MISMATCH");
                // These cursors are observed in the real callback, before fetch returns any records.
                runtime.b2.begin(id,LocalCollectorProbe.ownership(original),LocalCollectorProbe.positions(original),runtime.context(started,true));
                assigned=true;
            }
            @Override public void onPartitionsRevoked(Collection<TopicPartition> partitions) {
                if(!closed&&(assigned||!partitions.isEmpty()))throw new CollectionIntegrityException("R2_REVOKED");
                delegate.onPartitionsRevoked(partitions);
            }
            @Override public void onPartitionsLost(Collection<TopicPartition> partitions) {
                if(!closed)throw new CollectionIntegrityException("R2_ASSIGNMENT_LOST");
                delegate.onPartitionsLost(partitions);
            }
        };
    }
    private void fail(Throwable primary) {
        try {runtime.failed();}catch(RuntimeException secondary){primary.addSuppressed(secondary);}
    }
}
