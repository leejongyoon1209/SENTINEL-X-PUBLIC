package io.sentinelx.collector.telemetry;

import static io.sentinelx.collector.telemetry.TelemetryTestSupport.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.MockConsumer;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Real Kafka MockConsumer -> restricted adapter -> guarded NTFS native writer. No sockets. */
class FiniteCaptureTests {
    @TempDir Path temp;
    static final String TOPIC="sentinel.telemetry.v2.auth";
    static final String TENANT="11111111-1111-4111-8111-111111111111";
    static final TopicPartition TP=new TopicPartition(TOPIC,0);
    final AtomicBoolean cancelled=new AtomicBoolean();
    final Clock clock=Clock.fixed(INGEST,ZoneOffset.UTC);
    FiniteCaptureScope scope(long end) {
        return new FiniteCaptureScope(FiniteCaptureScope.VERSION,"SYNTHETIC",RUN_ID.toString(),TENANT,
                "b".repeat(64),"a".repeat(64),"capture-test","synthetic.invalid:9093","synthetic-cluster",
                List.of(new FiniteCaptureScope.Range(TOPIC,0,"AAAAAAAAAAAAAAAAAAAAAA",0,end)),spec().pseudonymEpochs(),
                temp.resolve("workspace").toString(),"2026-09-01T09:59:00Z","2026-09-01T11:00:00Z",
                5000,32,1024*1024,65536,10,100);
    }
    CaptureAuthority authority() {return new CaptureAuthority() {
        public Map<String,Object> authorize(FiniteCaptureScope s) {return Map.of("bootstrap.servers",s.bootstrapServers(),"security.protocol","SSL");}
        public void revalidate(FiniteCaptureScope s,java.time.Instant now) {}
    };}
    MockConsumer<byte[],byte[]> consumer(long end) {
        var c=spy(new MockConsumer<byte[],byte[]>(OffsetResetStrategy.NONE));
        c.updateBeginningOffsets(Map.of(TP,0L));c.updateEndOffsets(Map.of(TP,end));return c;
    }
    ConsumerRecord<byte[],byte[]> record(long offset) {
        var n=fixtureNode("auth.valid.json");n.withObject("/correlation").put("tenant_id",TENANT);
        var r=new ConsumerRecord<byte[],byte[]>(TOPIC,0,offset,null,CanonicalJson.bytes(n));
        r.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));return r;
    }
    FiniteCaptureDriver driver() {return new FiniteCaptureDriver(clock,System::nanoTime,stage->{});}
    FiniteCaptureDriver.Result run(FiniteCaptureScope s,MockConsumer<byte[],byte[]> c) throws Exception {
        return driver().capture(s,authority(),(ignored,config,budget)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled);
    }
    void noCommits(MockConsumer<byte[],byte[]> c) {
        assertThat(mockingDetails(c).getInvocations().stream().map(i->i.getMethod().getName()))
                .doesNotContain("commitSync","commitAsync","subscribe","enforceRebalance","committed","groupMetadata");
    }
    String receipts() throws Exception {
        var p=temp.resolve("workspace/roots").resolve(RUN_ID.toString()).resolve("capture-receipts");
        var text=new StringBuilder();try(var files=Files.list(p)) {
            for(var f:files.sorted().toList())text.append(Files.readString(f));
        }return text.toString();
    }
    @Test void exactIntervalOriginalBytesAndDuplicateCanonicalIdentityAreRetained() throws Exception {
        // Kafka records already exist before poll in the real path. Do not put
        // classpath reads/JSON fixture construction inside the capture budget.
        long preparation=System.nanoTime();
        var first=record(0);var second=record(1);
        long preparationNanos=System.nanoTime()-preparation;
        var c=consumer(2);c.schedulePollTask(()->{c.addRecord(first);c.addRecord(second);});
        // Measurement only: keep the real five-second clock, assertions and
        // native durable writes. Emit bounded stage names/times, never payloads.
        var cpu=java.lang.management.ManagementFactory.getThreadMXBean();
        long started=System.nanoTime(),cpuStarted=cpu.getCurrentThreadCpuTime();
        var stages=new java.util.ArrayList<Map<String,Object>>();
        var measured=new FiniteCaptureDriver(clock,System::nanoTime,stage->stages.add(Map.of(
                "stage",stage,"elapsed_nanos",System.nanoTime()-started,
                "thread_cpu_nanos",cpu.getCurrentThreadCpuTime()-cpuStarted)));
        FiniteCaptureDriver.Result result;
        try {
            result=measured.capture(scope(2),authority(),
                    (ignored,config,budget)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled);
        } finally {
            System.out.println("FINITE_CAPTURE_TIMING "+MAPPER.writeValueAsString(Map.of(
                    "deadline_millis",5000,"fixture_preparation_nanos",preparationNanos,
                    "stages",stages,"elapsed_nanos",System.nanoTime()-started)));
        }
        assertThat(result.classification()).isEqualTo("LOCAL_NONCOMMITTING_CAPTURE_EXPORTED");
        assertThat(result.received()).isEqualTo(2);
        assertThat(receipts()).contains("DURABLE_DISPOSITION","DUPLICATE","LOCAL_RANGE_DISPOSED","NOT_PROVABLE")
                .doesNotContain("ACK_INTENT","ACK_RETURNED","COMMIT_INTENT");
        assertThat(Files.readString(result.root().resolve("capture-original/000001.json")))
                .contains(java.util.Base64.getEncoder().encodeToString(record(0).value()));
        assertThat(result.root().resolve("capture-export/native/manifest.json")).exists();
        assertThat(c.closed()).isTrue();noCommits(c);
        assertThatThrownBy(()->run(scope(2),consumer(2))).isInstanceOf(java.nio.file.FileAlreadyExistsException.class);
    }
    @Test void emptyIntervalDoesNotPollOrClaimBrokerCompleteness() throws Exception {
        var c=consumer(0);run(scope(0),c);verify(c,never()).poll(any(Duration.class));noCommits(c);
    }
    FiniteCaptureScope serviceScope() {
        var node=(tools.jackson.databind.node.ObjectNode)MAPPER.valueToTree(scope(1));
        node.put("version",FiniteCaptureScope.SERVICE_VERSION);
        node.set("ranges",MAPPER.valueToTree(List.of(new FiniteCaptureScope.Range("sentinel.telemetry.v2.system-resource",0,"AAAAAAAAAAAAAAAAAAAAAA",0,1))));
        node.set("service",MAPPER.valueToTree(new FiniteCaptureScope.ServiceBinding("nexus-hr","e".repeat(64),"lab-capacity-v1")));
        return MAPPER.treeToValue(node,FiniteCaptureScope.class);
    }
    @Test void serviceScopePreservesOriginalNullTenantAndSealsThroughSameDriver() throws Exception {
        var tp=new TopicPartition("sentinel.telemetry.v2.system-resource",0);
        var c=spy(new MockConsumer<byte[],byte[]>(OffsetResetStrategy.NONE));
        c.updateBeginningOffsets(Map.of(tp,0L));c.updateEndOffsets(Map.of(tp,1L));
        var r=new ConsumerRecord<byte[],byte[]>(tp.topic(),0,0,("nexus-hr:"+"e".repeat(64)).getBytes(java.nio.charset.StandardCharsets.UTF_8),fixture("system-resource.valid.json"));
        r.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        c.schedulePollTask(()->c.addRecord(r));
        var driver=new FiniteCaptureDriver(Clock.fixed(java.time.Instant.parse("2026-09-01T10:00:11Z"),ZoneOffset.UTC),System::nanoTime,s->{});
        var result=driver.capture(serviceScope(),authority(),(s,p,b)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled);
        assertThat(result.received()).isEqualTo(1);
        assertThat(result.root().resolve("capture-export/native/manifest.json")).exists();
        assertThat(Files.readString(result.root().resolve("capture-original/000001.json")))
                .contains(java.util.Base64.getEncoder().encodeToString(r.value()));
        assertThat(receipts()).contains("LOCAL_EXPORT_WRITTEN");noCommits(c);
    }
    @Test void tenantSerializationAndDigestStayCompatibleAndServiceSubstitutionChangesDigest() {
        var node=(tools.jackson.databind.node.ObjectNode)MAPPER.valueToTree(scope(1));
        assertThat(node.has("service")).isFalse();
        assertThat(FiniteCaptureScope.mapper().treeToValue(node,FiniteCaptureScope.class).digest()).isEqualTo(scope(1).digest());
        assertThat(serviceScope().digest()).isNotEqualTo(scope(1).digest());
    }
    @ParameterizedTest @ValueSource(strings={"tenant","service","instance","capacity","epoch","source"})
    void serviceAuthorityRejectsCrossScopeOriginals(String mismatch) {
        var original=fixtureNode("system-resource.valid.json");
        switch(mismatch) {
        case "tenant" -> original.withObject("/correlation").put("tenant_id",TENANT);
        case "service" -> original.withObject("/correlation").put("service_id","unrelated");
        case "instance" -> original.withObject("/correlation").put("instance_id","f".repeat(64));
        case "capacity" -> original.withObject("/payload").put("capacity_revision","other");
        case "epoch" -> original.withObject("/pseudonym_contexts/instance").put("key_epoch","other");
        default -> { assertThatThrownBy(()->serviceScope().requireRecordAuthority(new SourceObservationValidator(MAPPER).parse(fixture("auth.valid.json"))))
                .hasMessage("CAPTURE_SERVICE_BINDING");return; }
        }
        assertThatThrownBy(()->serviceScope().requireRecordAuthority(new SourceObservationValidator(MAPPER).parse(CanonicalJson.bytes(original))))
                .isInstanceOf(CollectionIntegrityException.class);
    }
    @Test void originalServiceResourceCannotBeSmuggledThroughTenantCaptureGrant() throws Exception {
        String topic="sentinel.telemetry.v2.system-resource";
        var tp=new TopicPartition(topic,0);
        var node=(tools.jackson.databind.node.ObjectNode)MAPPER.valueToTree(scope(1));
        node.set("ranges",MAPPER.valueToTree(List.of(new FiniteCaptureScope.Range(topic,0,"AAAAAAAAAAAAAAAAAAAAAA",0,1))));
        var scoped=MAPPER.treeToValue(node,FiniteCaptureScope.class);
        byte[] original=fixture("system-resource.valid.json");
        assertThat(new SourceObservationValidator(MAPPER).parse(original).correlation().path("tenant_id").isNull()).isTrue();
        var c=spy(new MockConsumer<byte[],byte[]>(OffsetResetStrategy.NONE));
        c.updateBeginningOffsets(Map.of(tp,0L));c.updateEndOffsets(Map.of(tp,1L));
        var record=new ConsumerRecord<byte[],byte[]>(topic,0,0,null,original);
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        c.schedulePollTask(()->c.addRecord(record));
        assertThatThrownBy(()->run(scoped,c)).hasMessage("CAPTURE_TENANT_BINDING");
        assertThat(receipts()).contains("RECEIVED","FAILED").doesNotContain("LOCAL_EXPORT_WRITTEN","DURABLE_DISPOSITION");
        assertThat(temp.resolve("workspace/roots").resolve(RUN_ID.toString()).resolve("capture-original")).doesNotExist();
        assertThat(c.closed()).isTrue();noCommits(c);
        assertThat(original).isEqualTo(fixture("system-resource.valid.json"));
    }
    @Test void identicalPhysicalReplayIsRejectedWithoutSuccessfulExport() throws Exception {
        var c=consumer(2);
        // MockConsumer normally filters repeated offsets. Inject adversarial wire delivery at its actual interface.
        doReturn(new org.apache.kafka.clients.consumer.ConsumerRecords<>(Map.of(TP,List.of(record(0),record(0),record(1)))))
                .when(c).poll(any(Duration.class));
        assertThatThrownBy(()->run(scope(2),c)).hasMessage("CAPTURE_OFFSET_DUPLICATE");
        assertThat(receipts()).contains("FAILED").doesNotContain("LOCAL_EXPORT_WRITTEN");noCommits(c);
    }
    @Test void laterBufferedBacklogIsBudgetedButNeverStoredOrAccepted() throws Exception {
        var c=consumer(100);
        var later=new ConsumerRecord<byte[],byte[]>(TOPIC,0,2,null,"DO_NOT_RETAIN_BACKLOG".getBytes());
        doReturn(new org.apache.kafka.clients.consumer.ConsumerRecords<>(Map.of(TP,List.of(record(0),record(1),later))))
            .when(c).poll(any(Duration.class));
        var result=run(scope(2),c);
        assertThat(result.received()).isEqualTo(2);
        assertThat(receipts()).contains("DISCARDED_AFTER_END","\"discarded_after_end\":1","\"polled_records\":3")
            .doesNotContain("DO_NOT_RETAIN_BACKLOG");
        try(var files=Files.list(result.root().resolve("capture-original"))) {assertThat(files.count()).isEqualTo(2);}
        assertThat(result.root().resolve("capture-export/capture-original/000003.json")).doesNotExist();
        noCommits(c);
    }
    @Test void repeatedPollsPauseAtEndAndExcludeBufferedLaterRecords() throws Exception {
        var c=consumer(100);
        doReturn(new org.apache.kafka.clients.consumer.ConsumerRecords<>(Map.of(TP,List.of(record(0)))),
            new org.apache.kafka.clients.consumer.ConsumerRecords<>(Map.of(TP,List.of(record(1),record(2),record(3)))))
            .when(c).poll(any(Duration.class));
        assertThat(run(scope(2),c).received()).isEqualTo(2);
        verify(c,times(2)).poll(any(Duration.class));verify(c).pause(List.of(TP));noCommits(c);
    }
    @ParameterizedTest @ValueSource(strings={"gap_before_end","duplicate_backlog","backlog_budget"})
    void backlogCannotHideGapsDuplicateDeliveryOrExceedBudgets(String mode) throws Exception {
        var c=consumer(100);var s=mode.equals("backlog_budget")?changed("maxRecords",2):scope(2);
        var records=mode.equals("gap_before_end")?List.of(record(0),record(2)):
            mode.equals("duplicate_backlog")?List.of(record(0),record(1),record(2),record(2)):
            List.of(record(0),record(1),record(2));
        doReturn(new org.apache.kafka.clients.consumer.ConsumerRecords<>(Map.of(TP,records))).when(c).poll(any(Duration.class));
        String code=mode.equals("gap_before_end")?"CAPTURE_OFFSET_GAP":
            mode.equals("duplicate_backlog")?"CAPTURE_OFFSET_DUPLICATE":"CAPTURE_RECORD_LIMIT";
        assertThatThrownBy(()->run(s,c)).hasMessage(code);
        assertThat(receipts()).contains("FAILED").doesNotContain("LOCAL_EXPORT_WRITTEN");noCommits(c);
    }
    @ParameterizedTest @ValueSource(strings={"gap","outside","topic","partition","tenant","header","schema","malformed","trailing","metadata","key","conflict"})
    void invalidRecordsFailAtSpecificBoundaries(String kind) throws Exception {
        var c=consumer(2);var r=record(0);String code;
        switch(kind) {
        case "gap" -> {r=record(1);code="CAPTURE_OFFSET_GAP";}
        case "outside" -> {r=record(-1);code="CAPTURE_RECORD_OUTSIDE_RANGE";}
        case "topic" -> {r=new ConsumerRecord<>("sentinel.telemetry.v2.http-request",0,0,null,r.value());code="CAPTURE_RECORD_OUTSIDE_RANGE";}
        case "partition" -> {r=new ConsumerRecord<>(TOPIC,1,0,null,r.value());code="CAPTURE_RECORD_OUTSIDE_RANGE";}
        case "tenant" -> {var node=MAPPER.readTree(r.value()).deepCopy();((tools.jackson.databind.node.ObjectNode)node.path("correlation")).put("tenant_id",UUID.randomUUID().toString());
            r=new ConsumerRecord<>(TOPIC,0,0,null,CanonicalJson.bytes(node));r.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes());code="CAPTURE_TENANT_BINDING";}
        case "header" -> {r.headers().add("password","secret-value".getBytes());code="CAPTURE_RUN_HEADER";}
        case "schema" -> {var node=(tools.jackson.databind.node.ObjectNode)MAPPER.readTree(r.value());node.put("source_schema_version","99.0.0");r=new ConsumerRecord<>(TOPIC,0,0,null,CanonicalJson.bytes(node));code="CAPTURE_SOURCE_INVALID";}
        case "malformed" -> {r=new ConsumerRecord<>(TOPIC,0,0,null,"{password:secret}".getBytes());code="CAPTURE_SOURCE_INVALID";}
        case "trailing" -> {String text=new String(r.value(),java.nio.charset.StandardCharsets.UTF_8)+"{\"password\":\"hidden-secret\"}";
            r=new ConsumerRecord<>(TOPIC,0,0,null,text.getBytes(java.nio.charset.StandardCharsets.UTF_8));code="CAPTURE_SOURCE_INVALID";}
        case "metadata" -> {r=new ConsumerRecord<>(TOPIC,0,0,1,org.apache.kafka.common.record.TimestampType.CREATE_TIME,0,123,null,r.value(),r.headers(),java.util.Optional.empty());code="CAPTURE_RECORD_METADATA";}
        case "key" -> {r=new ConsumerRecord<>(TOPIC,0,0,"raw-secret-account".getBytes(),r.value());r.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes());code="CAPTURE_KEY_POLICY";}
        default -> {var node=(tools.jackson.databind.node.ObjectNode)MAPPER.readTree(r.value());node.put("event_id",UUID.randomUUID().toString());r=new ConsumerRecord<>(TOPIC,0,0,null,CanonicalJson.bytes(node));r.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,RUN_ID.toString().getBytes());code="CAPTURE_OFFSET_CONFLICT";}
        }
        var chosen=r;
        if(kind.equals("conflict"))doReturn(new org.apache.kafka.clients.consumer.ConsumerRecords<>(Map.of(TP,List.of(record(0),chosen))))
                .when(c).poll(any(Duration.class));
        else if(kind.equals("topic")||kind.equals("partition")||kind.equals("outside"))doReturn(new org.apache.kafka.clients.consumer.ConsumerRecords<>(
                Map.of(new TopicPartition(chosen.topic(),chosen.partition()),List.of(chosen)))).when(c).poll(any(Duration.class));
        else c.schedulePollTask(()->c.addRecord(chosen));
        assertThatThrownBy(()->run(scope(2),c)).hasMessage(code);
        assertThat(receipts()).contains("FAILED").doesNotContain("secret-value","{password:secret}","raw-secret-account");
        if(kind.equals("gap") || kind.equals("conflict"))assertThat(temp.resolve("workspace/roots").resolve(RUN_ID.toString())
                .resolve("capture-original").resolve(kind.equals("gap")?"000001.json":"000002.json")).exists();
        assertThat(temp.resolve("workspace/roots").resolve(RUN_ID.toString()).resolve("capture-export")).doesNotExist();
        assertThat(c.closed()).isTrue();noCommits(c);
    }
    @Test void noMessagesTerminatesAtMonotonicDeadlineWithoutSealing() throws Exception {
        var c=consumer(1);var ticks=new AtomicLong();
        var d=new FiniteCaptureDriver(clock,()->ticks.getAndAdd(50_000_000),stage->{});
        assertThatThrownBy(()->d.capture(scope(1),authority(),(s,p,budget)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled))
                .hasMessage("CAPTURE_DEADLINE");
        assertThat(receipts()).contains("FAILED").doesNotContain("LOCAL_EXPORT_WRITTEN");assertThat(c.closed()).isTrue();noCommits(c);
    }
    @ParameterizedTest @ValueSource(strings={"BEFORE_STORE","AFTER_STORE"})
    void storageUncertaintyNeverBecomesSuccessfulExport(String stage) throws Exception {
        var c=consumer(1);c.schedulePollTask(()->c.addRecord(record(0)));
        var d=new FiniteCaptureDriver(clock,System::nanoTime,at->{if(at.equals(stage))throw new CollectionIntegrityException("CAPTURE_WRITE_UNCERTAIN");});
        assertThatThrownBy(()->d.capture(scope(1),authority(),(s,p,budget)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled))
                .hasMessage("CAPTURE_WRITE_UNCERTAIN");
        assertThat(receipts()).contains("STORE_PENDING","FAILED").doesNotContain("DURABLE_DISPOSITION","LOCAL_EXPORT_WRITTEN");noCommits(c);
    }
    @Test void cancellationDuringStoreRetainsDispositionButDoesNotSeal() throws Exception {
        var c=consumer(1);c.schedulePollTask(()->c.addRecord(record(0)));
        var d=new FiniteCaptureDriver(clock,System::nanoTime,stage->{if(stage.equals("AFTER_STORE"))cancelled.set(true);});
        assertThatThrownBy(()->d.capture(scope(1),authority(),(s,p,budget)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled)).hasMessage("CAPTURE_CANCELLED");
        assertThat(receipts()).contains("DURABLE_DISPOSITION","FAILED").doesNotContain("LOCAL_EXPORT_WRITTEN");noCommits(c);
    }
    @ParameterizedTest @ValueSource(strings={"start","end","unknown"})
    void missingOrTruncatedBrokerBoundsAreNotGuessed(String kind) throws Exception {
        var c=consumer(1);
        if(kind.equals("start"))c.updateBeginningOffsets(Map.of(TP,1L));
        if(kind.equals("end"))c.updateEndOffsets(Map.of(TP,0L));
        if(kind.equals("unknown"))doReturn(Map.of()).when(c).endOffsets(anyCollection(),any(Duration.class));
        assertThatThrownBy(()->run(scope(1),c)).hasMessage("CAPTURE_BROKER_RANGE_UNAVAILABLE");verify(c,never()).poll(any(Duration.class));noCommits(c);
    }
    @Test void alteredAssignmentAndSubscriptionRefuse() throws Exception {
        var c=consumer(1);c.schedulePollTask(()->{var tp=new TopicPartition(TOPIC,1);c.assign(Set.of(tp));c.seek(tp,0);});
        assertThatThrownBy(()->run(scope(1),c)).hasMessage("CAPTURE_ASSIGNMENT_CHANGED");noCommits(c);
    }
    @Test void cancellationBeforeEffectsAndExpiredAuthorityCreateNoRoot() throws Exception {
        cancelled.set(true);assertThatThrownBy(()->run(scope(1),consumer(1))).hasMessage("CAPTURE_CANCELLED");
        assertThat(temp.resolve("workspace")).doesNotExist();cancelled.set(false);
        var expired=new FiniteCaptureDriver(Clock.systemUTC(),System::nanoTime,s->{});
        assertThatThrownBy(()->expired.capture(scope(1),authority(),(s,p,budget)->{throw new AssertionError();},cancelled)).hasMessage("CAPTURE_SCOPE_EXPIRED");
        assertThat(temp.resolve("workspace")).doesNotExist();
    }
    @ParameterizedTest @ValueSource(strings={"enable.auto.commit","group.id","group.instance.id","interceptor.classes","transactional.id"})
    void forbiddenRuntimeConfigurationRejectsBeforeOpening(String key) {
        var props=new java.util.HashMap<String,Object>(authority().authorize(scope(1)));props.put(key,"true");
        assertThatThrownBy(()->KafkaCaptureInput.configuration(scope(1),props)).hasMessage("CAPTURE_CLIENT_CONFIGURATION");
        assertThat(temp.resolve("workspace")).doesNotExist();
    }
    @Test void driverCapabilityHasNoCommitOrSubscriptionApi() {
        assertThat(java.util.Arrays.stream(KafkaCaptureInput.class.getDeclaredMethods()).map(java.lang.reflect.Method::getName))
                .doesNotContain("commitSync","commitAsync","subscribe","sendOffsetsToTransaction","alterConsumerGroupOffsets");
    }
    FiniteCaptureScope changed(String key,long value) {
        var node=(tools.jackson.databind.node.ObjectNode)MAPPER.valueToTree(scope(2));node.put(key,value);
        return MAPPER.treeToValue(node,FiniteCaptureScope.class);
    }
    @ParameterizedTest @ValueSource(strings={"maxBytes","maxRecords"})
    void resourceBudgetsRefuseBeforeAnotherDisposition(String budget) throws Exception {
        var s=budget.equals("maxRecords")?changed(budget,1):changed("maxRecordBytes",1);
        if(budget.equals("maxBytes")) {
            var node=(tools.jackson.databind.node.ObjectNode)MAPPER.valueToTree(s);node.put("maxBytes",1);s=MAPPER.treeToValue(node,FiniteCaptureScope.class);
        }
        var c=consumer(2);c.schedulePollTask(()->{c.addRecord(record(0));c.addRecord(record(1));});var chosen=s;
        assertThatThrownBy(()->run(chosen,c)).hasMessage(budget.equals("maxRecords")?"CAPTURE_RECORD_LIMIT":"CAPTURE_BYTE_LIMIT");
        assertThat(receipts()).doesNotContain("LOCAL_EXPORT_WRITTEN");noCommits(c);
    }
    @Test void scopeRoundTripStrictFieldsAndUnsupportedPartitions() {
        assertThat(MAPPER.treeToValue(MAPPER.valueToTree(scope(1)),FiniteCaptureScope.class)).isEqualTo(scope(1));
        assertThatThrownBy(()->new FiniteCaptureScope.Range("unapproved",0,"AAAAAAAAAAAAAAAAAAAAAA",0,1))
                .hasMessage("CAPTURE_RANGE_INVALID");
        assertThatThrownBy(()->new FiniteCaptureScope.Range(TOPIC,-1,"AAAAAAAAAAAAAAAAAAAAAA",0,1)).hasMessage("CAPTURE_RANGE_INVALID");
        assertThatThrownBy(()->new FiniteCaptureScope.Range(TOPIC,0,"AAAAAAAAAAAAAAAAAAAAAA",2,1)).hasMessage("CAPTURE_RANGE_INVALID");
        var node=(tools.jackson.databind.node.ObjectNode)MAPPER.valueToTree(scope(1));node.put("approval",true);
        assertThatThrownBy(()->FiniteCaptureScope.mapper().treeToValue(node,FiniteCaptureScope.class)).isInstanceOf(RuntimeException.class);
    }
    @Test void groupSubscriptionAtOpenIsRejectedWithoutPolling() throws Exception {
        var c=consumer(1);doReturn(Set.of(TOPIC)).when(c).subscription();
        assertThatThrownBy(()->run(scope(1),c)).hasMessage("CAPTURE_SUBSCRIPTION_FORBIDDEN");
        verify(c,never()).poll(any(Duration.class));noCommits(c);
    }
    @Test void authorizationRevocationAfterPollPreventsStorage() throws Exception {
        var c=consumer(1);var revoked=new AtomicBoolean();c.schedulePollTask(()->{c.addRecord(record(0));revoked.set(true);});
        var provider=new CaptureAuthority() {
            public Map<String,Object> authorize(FiniteCaptureScope s) {return authority().authorize(s);}
            public void revalidate(FiniteCaptureScope s,java.time.Instant now) {if(revoked.get())throw new CollectionIntegrityException("CAPTURE_AUTHORITY_REVOKED");}
        };
        assertThatThrownBy(()->driver().capture(scope(1),provider,(s,p,budget)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled))
                .hasMessage("CAPTURE_AUTHORITY_REVOKED");
        assertThat(receipts()).doesNotContain("STORE_PENDING");noCommits(c);
    }
    @Test void closeFailurePreservesPrimaryAndCannotReturnSuccess() throws Exception {
        var c=consumer(1);c.schedulePollTask(()->c.addRecord(record(1)));
        doThrow(new IllegalStateException("secret-close-password")).when(c).close(any(Duration.class));
        var thrown=catchThrowable(()->run(scope(1),c));assertThat(thrown).hasMessage("CAPTURE_OFFSET_GAP");
        assertThat(thrown.getSuppressed()).isNotEmpty();assertThat(receipts()).doesNotContain("secret-close-password","LOCAL_EXPORT_WRITTEN");noCommits(c);
    }
    @Test void threadInterruptionBeforeEffectsDoesNotCreateWorkspace() {
        var c=consumer(1);
        Thread.currentThread().interrupt();
        try {assertThatThrownBy(()->run(scope(1),c)).hasMessage("CAPTURE_INTERRUPTED");}
        finally {Thread.interrupted();}
        assertThat(temp.resolve("workspace")).doesNotExist();
    }
    @Test void simultaneousClaimantsNeverShareOrReuseWorkspace() throws Exception {
        var gate=new java.util.concurrent.CountDownLatch(1);
        try(var pool=java.util.concurrent.Executors.newFixedThreadPool(2)) {
            var jobs=new java.util.ArrayList<java.util.concurrent.Future<Boolean>>();
            for(int i=0;i<2;i++)jobs.add(pool.submit(()->{
                var c=consumer(0);gate.await();
                try {run(scope(0),c);return true;}
                catch(java.nio.file.FileAlreadyExistsException expected) {return false;}
            }));
            gate.countDown();int successes=0;
            for(var j:jobs)if(j.get(10,java.util.concurrent.TimeUnit.SECONDS))successes++;
            assertThat(successes).isEqualTo(1);
        }
    }
    @ParameterizedTest @ValueSource(strings={"NATIVE_BEFORE_STAGING","NATIVE_AFTER_PROMOTION","NATIVE_AFTER_REGISTRY"})
    void nativeIoFailureAndWriteThenExceptionRemainUnknown(String boundary) throws Exception {
        var c=consumer(1);c.schedulePollTask(()->c.addRecord(record(0)));
        var d=new FiniteCaptureDriver(clock,System::nanoTime,stage->{if(stage.equals(boundary))throw new java.io.IOException("synthetic disk exhaustion");});
        assertThatThrownBy(()->d.capture(scope(1),authority(),(s,p,budget)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled))
                .hasMessage("canonical evidence promotion failed");
        assertThat(receipts()).contains("STORE_PENDING","FAILED").doesNotContain("DURABLE_DISPOSITION","LOCAL_EXPORT_WRITTEN");
        assertThatThrownBy(()->run(scope(1),consumer(1))).isInstanceOf(java.nio.file.FileAlreadyExistsException.class);noCommits(c);
    }
    @Test void pollWakeupFromCancellationHasSpecificOutcome() throws Exception {
        var c=consumer(1);c.schedulePollTask(()->{cancelled.set(true);c.wakeup();});
        assertThatThrownBy(()->run(scope(1),c)).hasMessage("CAPTURE_CANCELLED");noCommits(c);
    }
    @Test void hiddenDuplicateJsonKeyNeverPersistsOriginalSecrets() throws Exception {
        var c=consumer(1);String text=new String(record(0).value(),java.nio.charset.StandardCharsets.UTF_8);
        text=text.replace("\"event_id\":","\"event_id\":\"secret-hidden-account\",\"event_id\":");
        var r=new ConsumerRecord<byte[],byte[]>(TOPIC,0,0,null,text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        c.schedulePollTask(()->c.addRecord(r));
        assertThatThrownBy(()->run(scope(1),c)).hasMessage("CAPTURE_SOURCE_INVALID");
        assertThat(receipts()).doesNotContain("secret-hidden-account");
        assertThat(temp.resolve("workspace/roots").resolve(RUN_ID.toString()).resolve("capture-original")).doesNotExist();noCommits(c);
    }
    @Test void actualChildTerminationLeavesPendingEvidenceAndPermanentNoReuse() throws Exception {
        Path args=temp.resolve("child.args");
        String command="-cp\n\""+System.getProperty("java.class.path").replace('\\','/')+"\"\n"
                +FiniteCaptureCrashProcess.class.getName()+"\n\""+temp.toString().replace('\\','/')+"\"\n";
        Files.writeString(args,command);
        Process child=new ProcessBuilder(Path.of(System.getProperty("java.home"),"bin/java.exe").toString(),"@"+args)
                .redirectErrorStream(true).start();
        try {
            assertThat(child.waitFor(15,java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            String output=new String(child.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);
            assertThat(child.exitValue()).isEqualTo(17);assertThat(output).contains("CAPTURE_CHILD_PENDING_PID=");
            System.out.println(output.trim()+" EXIT="+child.exitValue());
            assertThat(receipts()).contains("STORE_PENDING").doesNotContain("DURABLE_DISPOSITION","LOCAL_EXPORT_WRITTEN");
            assertThatThrownBy(()->run(scope(1),consumer(1))).isInstanceOf(java.nio.file.FileAlreadyExistsException.class);
        } finally {if(child.isAlive()){child.destroyForcibly();child.waitFor(5,java.util.concurrent.TimeUnit.SECONDS);}}
    }
    @Test void actualKafkaMetadataListenerRejectsUnknownAndChangedConsumerCluster() {
        var decoder=new CaptureBytesDeserializer();
        decoder.configure(Map.of(CaptureBytesDeserializer.EXPECTED_CLUSTER,"approved-cluster"),false);
        byte[] bytes=record(0).value();
        assertThatThrownBy(()->decoder.deserialize(TOPIC,bytes)).hasMessage("CAPTURE_CLUSTER_BINDING");
        var listeners=org.apache.kafka.clients.ClientUtils.configureClusterResourceListeners(List.of(decoder));
        listeners.onUpdate(new org.apache.kafka.common.ClusterResource("approved-cluster"));
        assertThat(decoder.deserialize(TOPIC,bytes)).isSameAs(bytes);
        listeners.onUpdate(new org.apache.kafka.common.ClusterResource("other-cluster"));
        assertThatThrownBy(()->decoder.deserialize(TOPIC,bytes)).hasMessage("CAPTURE_CLUSTER_BINDING");
        listeners.onUpdate(new org.apache.kafka.common.ClusterResource(null));
        assertThatThrownBy(()->decoder.deserialize(TOPIC,bytes)).hasMessage("CAPTURE_CLUSTER_BINDING");
    }
    @Test void realConsumerConfigHasNoGroupAndOnlyFixedSafeDecoders() {
        var config=KafkaCaptureInput.configuration(scope(1),authority().authorize(scope(1)));
        assertThat(config).doesNotContainKeys("group.id","group.instance.id","interceptor.classes");
        assertThat(config.get("enable.auto.commit")).isEqualTo(false);
        assertThat(config.get("max.poll.records")).isEqualTo(1);
        assertThat(config.get("value.deserializer")).isEqualTo(CaptureBytesDeserializer.class);
        assertThatThrownBy(()->new CaptureBytesDeserializer().configure(Map.of(),false)).hasMessage("CAPTURE_CLUSTER_BINDING");
    }
    @Test void cancellationDuringExportCannotReturnCompletedCapture() throws Exception {
        var c=consumer(1);c.schedulePollTask(()->c.addRecord(record(0)));
        var d=new FiniteCaptureDriver(clock,System::nanoTime,stage->{if(stage.equals("AFTER_EXPORT"))cancelled.set(true);});
        assertThatThrownBy(()->d.capture(scope(1),authority(),(s,p,budget)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled))
                .hasMessage("CAPTURE_CANCELLED");
        assertThat(receipts()).contains("LOCAL_EXPORT_WRITTEN","FAILED");noCommits(c);
    }
    @Test void deadlineAfterExportCannotReturnCompletedCaptureOrPermitRootReuse() throws Exception {
        var c=consumer(1);var first=record(0);c.schedulePollTask(()->c.addRecord(first));
        var ticks=new AtomicLong();
        var d=new FiniteCaptureDriver(clock,ticks::get,stage->{
            if(stage.equals("AFTER_EXPORT"))ticks.set(5_000_000_000L);
        });
        assertThatThrownBy(()->d.capture(scope(1),authority(),
                (s,p,budget)->KafkaCaptureInput.wrap(c,Duration.ofMillis(100)),cancelled))
                .hasMessage("CAPTURE_DEADLINE");
        assertThat(receipts()).contains("LOCAL_EXPORT_WRITTEN","FAILED","CAPTURE_DEADLINE");
        assertThat(temp.resolve("workspace/roots").resolve(RUN_ID.toString())
                .resolve("capture-export/native/manifest.json")).exists();
        assertThat(c.closed()).isTrue();noCommits(c);
        assertThatThrownBy(()->run(scope(1),consumer(1)))
                .isInstanceOf(java.nio.file.FileAlreadyExistsException.class);
    }
}
