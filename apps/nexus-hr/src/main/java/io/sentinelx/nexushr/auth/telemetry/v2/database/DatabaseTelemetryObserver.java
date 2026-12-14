package io.sentinelx.nexushr.auth.telemetry.v2.database;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextHolder;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap;
import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.springframework.stereotype.Component;

@Component
public final class DatabaseTelemetryObserver {
    record Completion(UUID eventId,Instant eventTime) {}
    private static final org.slf4j.Logger log=org.slf4j.LoggerFactory.getLogger(DatabaseTelemetryObserver.class);
    private final DatabaseTelemetryProperties properties;private final DatabaseTelemetryDurabilityService durability;private final Clock clock;
    public DatabaseTelemetryObserver(DatabaseTelemetryProperties properties,DatabaseTelemetryDurabilityService durability,Clock clock){this.properties=properties;this.durability=durability;this.clock=clock;}
    public boolean enabled(){return properties.enabled()&&!DatabaseTelemetrySuppression.active();}
    SourceOpportunityTap.Receipt opportunity(){
        return enabled()?durability.startOpportunity(RequestTelemetryContextHolder.current().orElse(null),clock.instant())
                :SourceOpportunityTap.Receipt.NONE;
    }
    Instant now(){return clock.instant();}
    public Completion completed(SqlNormalizer.Result normalized,long startedNanos,Object result,Throwable failure,String method){if(!enabled())return null;
        long latency=Math.max(0,(System.nanoTime()-startedNanos)/1_000);String outcome=outcome(failure);String error=error(failure);Long affected=rowsAffected(result,method);var observation=new DatabaseTelemetryObservation(UUID.randomUUID(),UUID.randomUUID(),normalized,outcome,error,latency,affected,null,clock.instant());
        try{if(durability.persist(RequestTelemetryContextHolder.current().orElse(null),observation))
            return new Completion(observation.eventId(),observation.eventTime());}
        catch(RuntimeException exception){log.error("Dataset v2 DATABASE telemetry persistence failed eventId={} failureCategory=TELEMETRY_PERSISTENCE_FAILED",observation.eventId());}
        return null;
    }
    private static Long rowsAffected(Object result,String method){if(!(method.contains("Update")||method.contains("Batch")))return null;if(result instanceof Number n)return n.longValue()<0?null:n.longValue();if(result instanceof int[] values){long sum=0;for(int v:values){if(v<0)return null;sum+=v;}return sum;}if(result instanceof long[] values){long sum=0;for(long v:values){if(v<0)return null;sum+=v;}return sum;}return null;}
    private static String outcome(Throwable failure){if(failure==null)return "SUCCESS";if(failure instanceof SQLTimeoutException)return "TIMEOUT";if(failure instanceof SQLException sql&&"57014".equals(sql.getSQLState()))return "CANCELLED";return "FAILURE";}
    private static String error(Throwable failure){if(failure==null)return null;if(failure instanceof SQLTimeoutException)return "TIMEOUT";if(failure instanceof SQLException sql){String state=sql.getSQLState();if(state!=null&&state.length()>=2)return switch(state.substring(0,2)){case "08"->"CONNECTION_FAILURE";case "22"->"DATA_EXCEPTION";case "23"->"CONSTRAINT_VIOLATION";case "40"->"TRANSACTION_ROLLBACK";case "42"->"DATABASE_EXECUTION_FAILURE";case "57"->"CANCELLED";default->"DATABASE_FAILURE";};}return "DATABASE_FAILURE";}
}
