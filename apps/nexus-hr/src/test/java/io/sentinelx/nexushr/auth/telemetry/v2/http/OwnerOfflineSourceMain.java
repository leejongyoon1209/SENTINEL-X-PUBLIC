package io.sentinelx.nexushr.auth.telemetry.v2.http;

import io.sentinelx.nexushr.auth.telemetry.v2.*;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.*;
import java.nio.file.*;
import java.time.*;
import java.time.format.DateTimeFormatterBuilder;
import java.util.*;
import org.springframework.mock.web.MockHttpServletRequest;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/** TEST JAR ONLY: independent signed provider/status process, synthetic source inputs.
 * No HTTP server, broker, database, password evaluation or production activation.
 */
public final class OwnerOfflineSourceMain {
    private OwnerOfflineSourceMain() {}
    public static void main(String[] args) throws Exception {
        if(args.length!=5)throw new IllegalArgumentException();
        var mapper=new ObjectMapper();
        var policy=mapper.readValue(Files.readAllBytes(Path.of(args[0])),OwnerD1RuntimeProvider.Policy.class);
        var envelope=mapper.readValue(Files.readAllBytes(Path.of(policy.grantPath())),OwnerD1RuntimeProvider.Envelope.class);
        var grant=mapper.readValue(Base64.getDecoder().decode(envelope.payloadBase64()),OwnerD1RuntimeProvider.Grant.class);
        var service=mapper.readTree(Files.readAllBytes(Path.of(args[4])));
        try(var provider=new OwnerD1RuntimeProvider(Path.of(args[0]),args[1],Clock.systemUTC())) {
            var counts=new java.util.concurrent.atomic.AtomicLong();
            var statuses=new ArrayList<ScopedPublicationStatus>();
            for(String key:List.of("Auth","Http","Application","Database","SystemResource"))statuses.add(new ScopedPublicationStatus() {
                public String detailKey(){return "datasetV2"+key+"Publication";}
                public Map<String,Object> forRun(UUID run){return ScopedPublicationStatus.counts(run,0L,0L,0L,counts.get()*(key.equals("Http")?2:1));}
            });
            var snapshots=new OwnerD1StatusPublisher(provider,statuses,Path.of(grant.root()),Clock.systemUTC(),1024);
            Path response=Path.of(args[2]),wire=Path.of(args[3]);
            boolean emitted=false;
            long deadline=System.nanoTime()+java.time.Duration.ofSeconds(120).toNanos();
            while(System.nanoTime()<deadline) {
                if(Files.exists(response)&&!emitted) {
                    var binding=grant.bindings().getFirst();
                    var client=mapper.readTree(Files.readAllBytes(response));
                    String requestId=client.path("data").path("request_id").asText();
                    var context=new RequestTelemetryContext(requestId,RequestIdOrigin.APPLICATION_GENERATED,Instant.now(),"nexus-hr");
                    context.enrichSource(binding.source());
                    var request=new MockHttpServletRequest("POST","/api/v1/auth/login");
                    request.addHeader("X-Sentinel-Correlation",binding.token());provider.admit(request,context);
                    if(context.ingressReceipt()==null)throw new IllegalStateException("SYNTHETIC_D1_NOT_ADMITTED");
                    IngressEvidence.authReached(context); // Explicit synthetic source hook, never inferred from401.
                    Files.createDirectory(wire);
                    var utc=new DateTimeFormatterBuilder().appendInstant(6).toFormatter();
                    Instant at=Instant.now().minusMillis(1);
                    for(String source:List.of("auth","http-request","http-response","application","database","system-resource")) {
                        ObjectNode node;
                        try(var input=OwnerOfflineSourceMain.class.getResourceAsStream("/"+source+".valid.json")) {
                            if(input==null)throw new IllegalArgumentException("SYNTHETIC_SOURCE_MISSING");
                            node=(ObjectNode)mapper.readTree(input);
                        }
                        node.put("event_time",utc.format(at));
                        if(source.equals("system-resource")) {
                            node.withObject("/correlation").putNull("tenant_id");
                            node.withObject("/correlation").put("service_id",service.path("serviceId").asText());
                            node.withObject("/correlation").put("instance_id",service.path("instanceId").asText());
                            node.withObject("/payload").put("capacity_revision",service.path("capacityRevision").asText());
                            node.withObject("/payload").put("sample_start",utc.format(at.minusSeconds(10)));
                            node.withObject("/payload").put("sample_end",utc.format(at));
                        } else {
                            node.withObject("/correlation").put("tenant_id",grant.scope().tenantId().toString());
                            node.withObject("/correlation").put("request_id",requestId);
                        }
                        if(source.equals("auth")) {
                            node.withObject("/payload").put("auth_event_type","AUTHENTICATION_FAILURE");
                            node.withObject("/payload").put("auth_result","FAILURE");
                            node.withObject("/payload").put("failure_category","BAD_CREDENTIALS");
                            node.withObject("/payload").putNull("role");
                            node.withObject("/correlation").putNull("actor_id");
                            node.withObject("/correlation").putNull("session_id");
                            node.withObject("/pseudonym_contexts").putNull("actor");
                        }
                        if(source.startsWith("http-")) {
                            if(source.equals("http-request"))node.withObject("/payload").put("route_template","/api/v1/auth/login");
                            else {node.withObject("/payload").put("status_code",401);node.withObject("/payload").put("status_class","CLIENT_ERROR");}
                        }
                        String type=node.path("telemetry_source").asText();UUID event=UUID.fromString(node.path("event_id").asText());
                        provider.producer().sourceObservation(type,source.equals("system-resource")?"SERVICE":"TENANT","OBSERVATION",event,at,null);
                        Files.write(wire.resolve(source+".json"),mapper.writeValueAsBytes(node),StandardOpenOption.CREATE_NEW);
                        try(var publication=provider.producer().beginSourcePublication(grant.scope().runId(),type,event)) {publication.returned();}
                    }
                    IngressEvidence.complete(context,true);
                    counts.set(1);emitted=true;
                }
                snapshots.sample();
                if(Boolean.TRUE.equals(provider.status().get("closed")))return;
                Thread.sleep(1000); // Same operational snapshot interval as the production publisher.
            }
            throw new IllegalStateException("SYNTHETIC_SOURCE_DEADLINE");
        }
    }
}
