package io.sentinelx.nexushr.auth.telemetry.v2.http;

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
public class HttpTelemetryOutboxRepository {
    private final JdbcClient jdbc;
    public HttpTelemetryOutboxRepository(JdbcClient jdbc) { this.jdbc=jdbc; }
    void insert(UUID id, UUID run, String topic, String key, String payload, Instant at) {
        String hash=sha256(payload);
        jdbc.sql("""
            INSERT INTO http_telemetry_outbox(event_id,collection_run_id,topic,partition_key,payload,
              payload_sha256,status,created_at,next_attempt_at)
            VALUES (:id,:run,:topic,:key,:payload,:hash,'PENDING',:at,:at) ON CONFLICT(event_id) DO NOTHING
            """).param("id",id).param("run",run).param("topic",topic).param("key",key)
            .param("payload",payload).param("hash",hash).param("at",Timestamp.from(at)).update();
        Integer matches=jdbc.sql("SELECT count(*) FROM http_telemetry_outbox WHERE event_id=:id AND collection_run_id=:run AND topic=:topic AND partition_key=:key AND payload_sha256=:hash AND payload=:payload")
            .param("id",id).param("run",run).param("topic",topic).param("key",key).param("hash",hash).param("payload",payload).query(Integer.class).single();
        if(matches!=1)throw new IllegalStateException("conflicting HTTP telemetry event identity");
    }
    void reject(UUID id,UUID run,String topic,String key,Instant at,String category){
        jdbc.sql("""
            INSERT INTO http_telemetry_outbox(event_id,collection_run_id,topic,partition_key,status,created_at,last_failure_category)
            VALUES(:id,:run,:topic,:key,'REJECTED',:at,:category) ON CONFLICT(event_id) DO NOTHING""")
            .param("id",id).param("run",run).param("topic",topic).param("key",key).param("at",Timestamp.from(at)).param("category",category).update();
    }
    void recordIngress(UUID run,String requestId,Instant ingressTime){
        jdbc.sql("""
            INSERT INTO http_telemetry_lifecycle(collection_run_id,request_id,ingress_time,state)
            VALUES(:run,:requestId,:ingress,'OPEN') ON CONFLICT(collection_run_id,request_id) DO NOTHING
            """).param("run",run).param("requestId",requestId).param("ingress",Timestamp.from(ingressTime)).update();
    }
    void recordTerminal(UUID run,String requestId,Instant ingressTime,Instant terminalAt,UUID requestEventId,UUID responseEventId){
        String state=requestEventId!=null&&responseEventId!=null?"TERMINAL_COMPLETE":"TERMINAL_INCOMPLETE";
        jdbc.sql("""
            INSERT INTO http_telemetry_lifecycle(collection_run_id,request_id,ingress_time,state,terminal_at,request_event_id,response_event_id)
            VALUES(:run,:requestId,:ingress,:state,:terminalAt,:requestEventId,:responseEventId)
            ON CONFLICT(collection_run_id,request_id) DO UPDATE SET
              state=excluded.state,terminal_at=excluded.terminal_at,
              request_event_id=excluded.request_event_id,response_event_id=excluded.response_event_id
            """).param("run",run).param("requestId",requestId).param("ingress",Timestamp.from(ingressTime))
            .param("state",state).param("terminalAt",Timestamp.from(terminalAt))
            .param("requestEventId",requestEventId).param("responseEventId",responseEventId).update();
    }
    List<UUID> pendingIds(Instant now,int limit){return jdbc.sql("SELECT event_id FROM http_telemetry_outbox WHERE status='PENDING' AND next_attempt_at<=:now ORDER BY created_at,event_id LIMIT :limit")
            .param("now",Timestamp.from(now)).param("limit",limit).query(UUID.class).list();}
    public List<UUID> pendingIds(UUID run,Instant now,int limit){
        if(run==null||limit<1||limit>4096)throw new IllegalArgumentException("B1_SELECTION_SCOPE");
        return jdbc.sql("SELECT event_id FROM http_telemetry_outbox WHERE collection_run_id=:run AND status='PENDING' AND next_attempt_at<=:now ORDER BY created_at,event_id LIMIT :limit")
            .param("run",run).param("now",Timestamp.from(now)).param("limit",limit).query(UUID.class).list();}
    Optional<Pending> lock(UUID id){return jdbc.sql("SELECT event_id,collection_run_id,topic,partition_key,payload,payload_sha256,attempt_count FROM http_telemetry_outbox WHERE event_id=:id AND status='PENDING' FOR UPDATE SKIP LOCKED")
            .param("id",id).query((rs,row)->new Pending(rs.getObject("event_id",UUID.class),rs.getObject("collection_run_id",UUID.class),rs.getString("topic"),rs.getString("partition_key"),rs.getString("payload"),rs.getString("payload_sha256"),rs.getInt("attempt_count"))).optional();}
    void published(UUID id,Instant at){jdbc.sql("UPDATE http_telemetry_outbox SET status='PUBLISHED',attempt_count=attempt_count+1,last_attempt_at=:at,published_at=:at,next_attempt_at=NULL,last_failure_category=NULL WHERE event_id=:id AND status='PENDING'").param("id",id).param("at",Timestamp.from(at)).update();}
    void failed(UUID id,Instant at,Instant next,boolean terminal){jdbc.sql("UPDATE http_telemetry_outbox SET status=:status,attempt_count=attempt_count+1,last_attempt_at=:at,next_attempt_at=:next,last_failure_category='KAFKA_SEND_FAILED' WHERE event_id=:id AND status='PENDING'")
            .param("id",id).param("status",terminal?"FAILED":"PENDING").param("at",Timestamp.from(at)).param("next",terminal?null:Timestamp.from(next)).update();}
    Counts counts(){return jdbc.sql("""
        SELECT count(*) FILTER(WHERE status<>'REJECTED') created,count(*) FILTER(WHERE status='PENDING') pending,
        coalesce(sum(attempt_count),0) attempts,count(*) FILTER(WHERE status='PUBLISHED') published,
        coalesce(sum(greatest(attempt_count-1,0)),0) retries,count(*) FILTER(WHERE status='FAILED') failed,
        count(*) FILTER(WHERE status='REJECTED') rejected FROM http_telemetry_outbox""")
        .query((rs,row)->new Counts(rs.getLong("created"),rs.getLong("pending"),rs.getLong("attempts"),rs.getLong("published"),rs.getLong("retries"),rs.getLong("failed"),rs.getLong("rejected"))).single();}
    Counts counts(UUID run){return jdbc.sql("""
        SELECT count(*) FILTER(WHERE status<>'REJECTED') created,count(*) FILTER(WHERE status='PENDING') pending,
        coalesce(sum(attempt_count),0) attempts,count(*) FILTER(WHERE status='PUBLISHED') published,
        coalesce(sum(greatest(attempt_count-1,0)),0) retries,count(*) FILTER(WHERE status='FAILED') failed,
        count(*) FILTER(WHERE status='REJECTED') rejected FROM http_telemetry_outbox WHERE collection_run_id=:run""")
        .param("run",run).query((rs,row)->new Counts(rs.getLong("created"),rs.getLong("pending"),rs.getLong("attempts"),
        rs.getLong("published"),rs.getLong("retries"),rs.getLong("failed"),rs.getLong("rejected"))).single();}
    LinkageCounts linkageCounts(){return jdbc.sql("""
        SELECT count(*) FILTER(WHERE has_request AND has_response) paired,
          count(*) FILTER(WHERE has_request AND NOT has_response) request_only,
          count(*) FILTER(WHERE has_response AND NOT has_request) response_only
        FROM (
          SELECT partition_key,
            bool_or(topic='sentinel.telemetry.v2.http-request' AND status<>'REJECTED') has_request,
            bool_or(topic='sentinel.telemetry.v2.http-response' AND status<>'REJECTED') has_response
          FROM http_telemetry_outbox GROUP BY partition_key
        ) linkage
        """).query((rs,row)->new LinkageCounts(rs.getLong("paired"),rs.getLong("request_only"),rs.getLong("response_only"))).single();}
    LifecycleCounts lifecycleCounts(UUID run){return jdbc.sql("""
        SELECT count(*) FILTER(WHERE state='OPEN') open,
          count(*) FILTER(WHERE state='TERMINAL_COMPLETE') terminal_complete,
          count(*) FILTER(WHERE state='TERMINAL_INCOMPLETE') terminal_incomplete
        FROM http_telemetry_lifecycle WHERE collection_run_id=:run
        """).param("run",run).query((rs,row)->new LifecycleCounts(rs.getLong("open"),rs.getLong("terminal_complete"),rs.getLong("terminal_incomplete"))).single();}
    private static String sha256(String payload){try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8)));}catch(java.security.NoSuchAlgorithmException e){throw new IllegalStateException(e);}}
    record Pending(UUID eventId,UUID runId,String topic,String key,String payload,String payloadSha256,int attemptCount){}
    record Counts(long created,long pending,long attempts,long published,long retries,long failed,long rejected){}
    record LinkageCounts(long paired,long requestOnly,long responseOnly){}
    record LifecycleCounts(long open,long terminalComplete,long terminalIncomplete){}
}
