package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.apache.kafka.common.Uuid;
import org.apache.kafka.common.errors.IllegalGenerationException;
import org.apache.kafka.common.errors.StaleMemberEpochException;
import org.apache.kafka.common.errors.UnknownMemberIdException;
import org.apache.kafka.common.message.JoinGroupRequestData;
import org.apache.kafka.common.message.OffsetCommitRequestData;
import org.apache.kafka.common.protocol.Errors;
import org.apache.kafka.common.utils.LogContext;
import org.apache.kafka.common.utils.Time;
import org.apache.kafka.coordinator.group.CommitPartitionValidator;
import org.apache.kafka.coordinator.group.GroupCoordinatorConfig;
import org.apache.kafka.coordinator.group.GroupMetadataManager;
import org.apache.kafka.coordinator.group.OffsetMetadataManager;
import org.apache.kafka.coordinator.group.classic.ClassicGroup;
import org.apache.kafka.coordinator.group.classic.ClassicGroupMember;
import org.apache.kafka.coordinator.group.classic.ClassicGroupState;
import org.apache.kafka.coordinator.group.metrics.GroupCoordinatorMetricsShard;
import org.apache.kafka.coordinator.group.modern.consumer.ConsumerGroup;
import org.apache.kafka.coordinator.group.modern.consumer.ConsumerGroupMember;
import org.apache.kafka.image.MetadataImage;
import org.apache.kafka.server.authorizer.AuthorizableRequestContext;
import org.apache.kafka.timeline.SnapshotRegistry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Actual cached Kafka 4.2.1 broker handlers, not a server, socket or committed log. */
class CollectorBrokerProtocolTests {
    @TempDir Path temp;
    static final String GROUP="synthetic-group", MEMBER="synthetic-member";

    ClassicGroup classic(int generation) {
        var group=new ClassicGroup(new LogContext(),GROUP,ClassicGroupState.STABLE,Time.SYSTEM,
                generation,Optional.of(MEMBER),Optional.of("consumer"),Optional.of("range"),Optional.empty());
        var protocols=new JoinGroupRequestData.JoinGroupRequestProtocolCollection();
        protocols.add(new JoinGroupRequestData.JoinGroupRequestProtocol().setName("range").setMetadata(new byte[0]));
        group.add(new ClassicGroupMember(MEMBER,Optional.empty(),"synthetic-client","synthetic-host",
                30000,30000,"consumer",protocols));
        return group;
    }
    OffsetCommitRequestData request(int generation) {
        return new OffsetCommitRequestData().setGroupId(GROUP).setMemberId(MEMBER)
                .setGenerationIdOrMemberEpoch(generation)
                .setTopics(List.of(new OffsetCommitRequestData.OffsetCommitRequestTopic()
                    .setName(C2BoundaryTests.TP.topic()).setPartitions(List.of(
                        new OffsetCommitRequestData.OffsetCommitRequestPartition().setPartitionIndex(0)
                            .setCommittedOffset(11).setCommittedMetadata("")))));
    }
    OffsetMetadataManager manager(ClassicGroup group) {
        var groups=mock(GroupMetadataManager.class);when(groups.group(GROUP)).thenReturn(group);
        var config=mock(GroupCoordinatorConfig.class);
        return new OffsetMetadataManager.Builder().withLogContext(new LogContext())
                .withSnapshotRegistry(new SnapshotRegistry(new LogContext())).withTime(Time.SYSTEM)
                .withMetadataImage(MetadataImage.EMPTY).withGroupMetadataManager(groups)
                .withGroupCoordinatorConfig(config)
                .withGroupCoordinatorMetricsShard(mock(GroupCoordinatorMetricsShard.class)).build();
    }
    AuthorizableRequestContext context() {
        var ctx=mock(AuthorizableRequestContext.class);when(ctx.requestVersion()).thenReturn(9);return ctx;
    }
    @Test void oldWireGenerationIsRejectedByActualBrokerHandler() {
        assertThatThrownBy(()->manager(classic(8)).commitOffset(context(),request(7)))
                .isInstanceOf(IllegalGenerationException.class);
    }
    @Test void unknownWireMemberIsRejectedByActualBrokerHandler() {
        var data=request(7).setMemberId("not-a-member");
        assertThatThrownBy(()->manager(classic(7)).commitOffset(context(),data))
                .isInstanceOf(UnknownMemberIdException.class);
    }
    @Test void validGroupGenerationCanAdmitAnUnassignedPartition() {
        var group=classic(7);assertThat(group.member(MEMBER).hasAssignment()).isFalse();
        assertThat(group.validateOffsetCommit(MEMBER,null,7,false,9)).isSameAs(CommitPartitionValidator.NO_OP);
        var result=manager(group).commitOffset(context(),request(7));
        assertThat(result.records()).hasSize(1); // Proposed log record, NOT a durable broker commit.
        assertThat(result.response().topics().get(0).partitions().get(0).errorCode()).isEqualTo(Errors.NONE.code());
    }
    @Test void modernProtocolAlsoValidatesEpochNotApplicationPartitionLease() {
        var group=new ConsumerGroup(new LogContext(),new SnapshotRegistry(new LogContext()),GROUP);
        group.updateMember(new ConsumerGroupMember.Builder(MEMBER).setMemberEpoch(8).build());
        assertThatThrownBy(()->group.validateOffsetCommit(MEMBER,null,7,false,9))
                .isInstanceOf(StaleMemberEpochException.class);
        var validator=group.validateOffsetCommit(MEMBER,null,8,false,9);
        assertThat(validator).isSameAs(CommitPartitionValidator.NO_OP);
        assertThatCode(()->validator.validate("unassigned-topic",Uuid.randomUuid(),999)).doesNotThrowAnyException();
    }
    @Test void manualAssignmentWithoutMembershipDoesNotAcquireGenerationFencing() {
        var group=new ClassicGroup(new LogContext(),GROUP,ClassicGroupState.EMPTY,Time.SYSTEM);
        assertThat(group.validateOffsetCommit("",null,-1,false,9)).isSameAs(CommitPartitionValidator.NO_OP);
    }
    @Test void transactionOffsetValidationDoesNotCreateAPartitionLease() {
        var group=classic(7);
        assertThat(group.validateOffsetCommit(MEMBER,null,7,true,9)).isSameAs(CommitPartitionValidator.NO_OP);
        assertThatThrownBy(()->group.validateOffsetCommit(MEMBER,null,6,true,9))
                .isInstanceOf(IllegalGenerationException.class);
    }
    @Test void localRevocationInsideSubmittedCallDoesNotPreventBrokerRecordAdmission() throws Exception {
        var boundary=new C2BoundaryTests();boundary.temp=temp;boundary.setup();
        var broker=manager(classic(7));var admitted=new java.util.concurrent.atomic.AtomicInteger();
        doAnswer(call->{
            boundary.ledger.revoke(C2BoundaryTests.PART);
            admitted.addAndGet(broker.commitOffset(context(),request(7)).records().size());
            return null;
        }).when(boundary.raw).commitSync(anyMap(),any(java.time.Duration.class));
        assertThatThrownBy(()->boundary.ack(boundary.observe(10,true),11)).hasMessage("C2_COMMIT_FAILED");
        assertThat(admitted.get()).isEqualTo(1);
        assertThat(boundary.journal()).contains("CALL_UNKNOWN").doesNotContain("CALL_RETURNED");
        assertThatThrownBy(boundary.fence::sealOriginal).hasMessage("C2_ORIGINAL_INVALID");
    }
    @Test void brokerGenerationChangeRejectsSubmissionButLocalOutcomeRemainsUnknown() throws Exception {
        var boundary=new C2BoundaryTests();boundary.temp=temp;boundary.setup();
        var broker=manager(classic(8));
        doAnswer(call->{broker.commitOffset(context(),request(7));return null;})
                .when(boundary.raw).commitSync(anyMap(),any(java.time.Duration.class));
        assertThatThrownBy(()->boundary.ack(boundary.observe(10,true),11))
                .hasMessage("C2_COMMIT_FAILED").hasRootCauseInstanceOf(IllegalGenerationException.class);
        assertThat(boundary.journal()).contains("CALL_UNKNOWN").doesNotContain("CALL_RETURNED");
    }
    @Test void recordAdmissionAndLaterGenerationChangeAreDifferentBoundaries() {
        var old=classic(7);var result=manager(old).commitOffset(context(),request(7));
        old.remove(MEMBER);
        assertThat(result.records()).hasSize(1); // Losing membership cannot retract this returned object.
        assertThatThrownBy(()->old.validateOffsetCommit(MEMBER,null,7,false,9))
                .isInstanceOf(UnknownMemberIdException.class);
    }
}
