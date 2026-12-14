package io.sentinelx.nexushr.auth.telemetry.v2.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class ApplicationTelemetryOutboxRepository {
    private final JdbcClient jdbc;public ApplicationTelemetryOutboxRepository(JdbcClient jdbc){this.jdbc=jdbc;}
    void insert(UUID id,UUID run,String key,String payload,Instant at){String hash=sha256(payload);
        jdbc.sql("""
            INSERT INTO application_telemetry_outbox(event_id,collection_run_id,topic,partition_key,payload,payload_sha256,status,created_at,next_attempt_at)
            VALUES(:id,:run,:topic,:key,:payload,:hash,'PENDING',:at,:at) ON CONFLICT(event_id) DO NOTHING""")
            .param("id",id).param("run",run).param("topic",ApplicationTelemetryProperties.TOPIC).param("key",key).param("payload",payload).param("hash",hash).param("at",Timestamp.from(at)).update();
        Integer matches=jdbc.sql("SELECT count(*) FROM application_telemetry_outbox WHERE event_id=:id AND collection_run_id=:run AND topic=:topic AND partition_key=:key AND payload_sha256=:hash AND payload=:payload")
            .param("id",id).param("run",run).param("topic",ApplicationTelemetryProperties.TOPIC).param("key",key).param("hash",hash).param("payload",payload).query(Integer.class).single();
        if(matches!=1)throw new IllegalStateException("conflicting APPLICATION telemetry event identity");}
    void reject(UUID id,UUID run,String key,Instant at,String category){jdbc.sql("""
            INSERT INTO application_telemetry_outbox(event_id,collection_run_id,topic,partition_key,status,created_at,last_failure_category)
            VALUES(:id,:run,:topic,:key,'REJECTED',:at,:category) ON CONFLICT(event_id) DO NOTHING""")
            .param("id",id).param("run",run).param("topic",ApplicationTelemetryProperties.TOPIC).param("key",key).param("at",Timestamp.from(at)).param("category",category).update();}
    void recordStarted(UUID run,UUID operationId,String requestId,String action,String resource,Instant at){jdbc.sql("""
            INSERT INTO application_telemetry_lifecycle(collection_run_id,operation_id,request_id,action,resource_class,started_at,state)
            VALUES(:run,:operationId,:requestId,:action,:resource,:at,'OPEN') ON CONFLICT(collection_run_id,operation_id) DO NOTHING""")
            .param("run",run).param("operationId",operationId).param("requestId",requestId).param("action",action).param("resource",resource).param("at",Timestamp.from(at)).update();}
    void recordTerminal(UUID run,UUID operationId,Instant at,UUID eventId){String state=eventId==null?"TERMINAL_INCOMPLETE":"TERMINAL_COMPLETE";
        int updated=jdbc.sql("UPDATE application_telemetry_lifecycle SET state=:state,terminal_at=:at,event_id=:eventId WHERE collection_run_id=:run AND operation_id=:operationId")
                .param("state",state).param("at",Timestamp.from(at)).param("eventId",eventId).param("run",run).param("operationId",operationId).update();
        if(updated!=1)throw new IllegalStateException("APPLICATION lifecycle start evidence is unavailable");}
    List<UUID> pendingIds(Instant now,int limit){return jdbc.sql("SELECT event_id FROM application_telemetry_outbox WHERE status='PENDING' AND next_attempt_at<=:now ORDER BY created_at,event_id LIMIT :limit")
            .param("now",Timestamp.from(now)).param("limit",limit).query(UUID.class).list();}
    Optional<Pending> lock(UUID id){return jdbc.sql("SELECT event_id,collection_run_id,topic,partition_key,payload,payload_sha256,attempt_count FROM application_telemetry_outbox WHERE event_id=:id AND status='PENDING' FOR UPDATE SKIP LOCKED")
            .param("id",id).query((rs,row)->new Pending(rs.getObject("event_id",UUID.class),rs.getObject("collection_run_id",UUID.class),rs.getString("topic"),rs.getString("partition_key"),rs.getString("payload"),rs.getString("payload_sha256"),rs.getInt("attempt_count"))).optional();}
    void published(UUID id,Instant at){jdbc.sql("UPDATE application_telemetry_outbox SET status='PUBLISHED',attempt_count=attempt_count+1,last_attempt_at=:at,published_at=:at,next_attempt_at=NULL,last_failure_category=NULL WHERE event_id=:id AND status='PENDING'").param("id",id).param("at",Timestamp.from(at)).update();}
    void failed(UUID id,Instant at,Instant next,boolean terminal){jdbc.sql("UPDATE application_telemetry_outbox SET status=:status,attempt_count=attempt_count+1,last_attempt_at=:at,next_attempt_at=:next,last_failure_category='KAFKA_SEND_FAILED' WHERE event_id=:id AND status='PENDING'")
            .param("id",id).param("status",terminal?"FAILED":"PENDING").param("at",Timestamp.from(at)).param("next",terminal?null:Timestamp.from(next)).update();}
    Counts counts(UUID run){return jdbc.sql("""
        SELECT count(*) FILTER(WHERE o.status<>'REJECTED') created,count(*) FILTER(WHERE o.status='PENDING') pending,
        coalesce(sum(o.attempt_count),0) attempts,count(*) FILTER(WHERE o.status='PUBLISHED') published,coalesce(sum(greatest(o.attempt_count-1,0)),0) retries,
        count(*) FILTER(WHERE o.status='FAILED') failed,count(*) FILTER(WHERE o.status='REJECTED') rejected,
        (SELECT count(*) FROM application_telemetry_lifecycle l WHERE l.collection_run_id=:run AND l.state='OPEN') open,
        (SELECT count(*) FROM application_telemetry_lifecycle l WHERE l.collection_run_id=:run AND l.state='TERMINAL_COMPLETE') terminal_complete,
        (SELECT count(*) FROM application_telemetry_lifecycle l WHERE l.collection_run_id=:run AND l.state='TERMINAL_INCOMPLETE') terminal_incomplete
        FROM application_telemetry_outbox o WHERE o.collection_run_id=:run""").param("run",run).query((rs,row)->new Counts(rs.getLong("created"),rs.getLong("pending"),rs.getLong("attempts"),rs.getLong("published"),rs.getLong("retries"),rs.getLong("failed"),rs.getLong("rejected"),rs.getLong("open"),rs.getLong("terminal_complete"),rs.getLong("terminal_incomplete"))).single();}
    private static String sha256(String payload){try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8)));}catch(java.security.NoSuchAlgorithmException exception){throw new IllegalStateException(exception);}}
    record Pending(UUID eventId,UUID runId,String topic,String key,String payload,String payloadSha256,int attemptCount){}
    record Counts(long created,long pending,long attempts,long published,long retries,long failed,long rejected,long open,long terminalComplete,long terminalIncomplete){}
}
