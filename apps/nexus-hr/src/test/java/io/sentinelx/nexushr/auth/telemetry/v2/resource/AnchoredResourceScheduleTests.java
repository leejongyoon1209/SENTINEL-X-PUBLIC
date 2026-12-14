package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.scheduling.support.SimpleTriggerContext;
import tools.jackson.databind.JsonNode;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

/** Actual Spring trigger/clock and native fixture journals, with no Source authority or services. */
class AnchoredResourceScheduleTests {
    @TempDir Path temp;
    LocalResourceFixture.Harness grid(String root,Instant anchor,Instant now) throws Exception {
        return new LocalResourceFixture.Harness(temp.resolve(root),"c".repeat(64),"normal",anchor,now);
    }
    List<JsonNode> facts(String root) throws Exception {
        try(var paths=Files.list(temp.resolve(root+"/producer-facts"))) {
            var result=new ArrayList<JsonNode>();var mapper=new tools.jackson.databind.ObjectMapper();
            for(var p:paths.sorted().toList()) {
                var n=mapper.readTree(Files.readAllBytes(p));
                if(n.path("kind").asText().equals("SCHEDULER"))result.add(n.path("data"));
            }
            return result;
        }
    }
    List<JsonNode> phase(String root,String phase) throws Exception {
        return facts(root).stream().filter(n->n.path("phase").asText().equals(phase)).toList();
    }
    @Test void firstDueIsStrictlyNextGridBoundaryIncludingExactBoundaryAndBeforeAnchor() throws Exception {
        var t0=LocalResourceFixture.T0;
        try(var h=grid("exact",t0,t0)) {
            assertThat(phase("exact","PLANNED").getFirst().path("due_at").asText()).isEqualTo(t0.plusSeconds(10).toString());
        }
        try(var h=grid("pre",t0,t0.minusSeconds(11))) {
            assertThat(phase("pre","PLANNED").getFirst().path("due_at").asText()).isEqualTo(t0.minusSeconds(10).toString());
        }
        try(var h=grid("fraction",t0,t0.minusSeconds(10).minusNanos(1))) {
            assertThat(phase("fraction","PLANNED").getFirst().path("due_at").asText()).isEqualTo(t0.minusSeconds(10).toString());
        }
    }
    @Test void completionDoesNotShiftGridAndAllRealFactsCarryExplicitV2Binding() throws Exception {
        var t0=LocalResourceFixture.T0;
        try(var h=grid("grid",t0,t0.minusSeconds(11))) {
            h.tick();h.tick();h.schedule.close();
            var completed=phase("grid","COMPLETED");assertThat(completed).hasSize(2);
            for(var n:completed) {
                var due=Instant.parse(n.path("due_at").asText());
                var actual=Instant.parse(n.path("completed_at").asText());
                assertThat(Instant.parse(n.path("next_due").asText())).isEqualTo(due.plusSeconds(10));
                assertThat(actual).isAfter(due);
                assertThat(actual).isAfter(Instant.parse(n.path("sample_end").asText()));
            }
            for(var n:facts("grid")) {
                assertThat(n.path("version").asText()).isEqualTo("local-resource-schedule-v2");
                assertThat(n.path("cadence_anchor_at").asText()).isEqualTo(t0.toString());
                assertThat(n.path("cadence_seconds").asInt()).isEqualTo(10);
                assertThat(n.path("cadence_mode").asText()).isEqualTo("ANCHORED_FIXED_RATE");
            }
            assertThat(phase("grid","PLANNED")).allSatisfy(n->assertThat(n.path("basis").asText())
                    .isEqualTo("SPRING_TRIGGER_ANCHORED_FIXED_RATE"));
        }
    }
    @Test void nativePilotAnchorPlus3540HasExactlyTheSameTenSecondPhase() throws Exception {
        var t0=LocalResourceFixture.T0;
        try(var a=grid("a",t0,t0.minusSeconds(11));var b=grid("b",t0.plusSeconds(3540),t0.minusSeconds(11))) {
            a.tick();b.tick();
            assertThat(phase("a","COMPLETED").getFirst().path("due_at").asText())
                    .isEqualTo(phase("b","COMPLETED").getFirst().path("due_at").asText());
            assertThat(phase("b","COMPLETED").getFirst().path("cadence_anchor_at").asText())
                    .isEqualTo(t0.plusSeconds(3540).toString());
        }
    }
    @Test void delayedInvocationKeepsActualStartAndDoesNotDriftNextDue() throws Exception {
        var t0=LocalResourceFixture.T0;
        try(var h=grid("late",t0,t0.minusSeconds(11))) {
            h.scheduler.executor.tick(Duration.ofSeconds(3));
            var n=phase("late","COMPLETED").getFirst();var due=Instant.parse(n.path("due_at").asText());
            assertThat(Instant.parse(n.path("started_at").asText())).isEqualTo(due.plusMillis(3020));
            assertThat(Instant.parse(n.path("next_due").asText())).isEqualTo(due.plusSeconds(10));
        }
    }
    @Test void callbackAfterTheFollowingSlotNeverBackfillsAMeasurement() throws Exception {
        var t0=LocalResourceFixture.T0;
        try(var h=grid("miss",t0,t0.minusSeconds(11))) {
            h.scheduler.executor.tick(Duration.ofSeconds(10));
            assertThat(phase("miss","STARTED")).isEmpty();
            assertThat(phase("miss","COMPLETED")).isEmpty();
            assertThat(phase("miss","FAILED")).hasSize(1);
            assertThat(h.capture.count).isZero();assertThat(h.scheduler.executor.items).isEmpty();
        }
    }
    @Test void bodyCrossingNextSlotRecordsCompletionThenFailsMissedWithoutCatchup() throws Exception {
        var t0=LocalResourceFixture.T0;
        try(var h=grid("slow",t0,t0.minusSeconds(11))) {
            h.measurementDelay=Duration.ofSeconds(10);
            assertThatThrownBy(h::tick).hasMessage("LOCAL_SCHEDULER_GRID_SLOT_MISSED");
            assertThat(phase("slow","COMPLETED")).hasSize(1);
            assertThat(phase("slow","STARTED")).hasSize(1);
            assertThat(phase("slow","PLANNED")).hasSize(2);
            assertThat(phase("slow","FAILED")).hasSize(1);
            assertThat(h.capture.count).isEqualTo(1);assertThat(h.scheduler.executor.items).isEmpty();
        }
    }
    @Test void anchorRequiresExactOptInAndMinuteAlignmentBeforeClaimingSampler() {
        var sampler=mock(SystemResourceSampler.class);when(sampler.interval()).thenReturn(Duration.ofSeconds(10));
        var clock=Clock.fixed(LocalResourceFixture.T0,ZoneOffset.UTC);
        for(var anchor:Arrays.asList(null,LocalResourceFixture.T0.plusNanos(1),LocalResourceFixture.T0.plusSeconds(1)))
            assertThatThrownBy(()->new LocalResourceSchedule(sampler,clock,LocalResourceSchedule.GRID_SCHEDULE_ID,
                    LocalResourceFixture.INSTANCE,anchor)).hasMessage("LOCAL_SCHEDULER_GRID_BINDING");
        assertThatThrownBy(()->new LocalResourceSchedule(sampler,clock,"old-schedule",LocalResourceFixture.INSTANCE,
                LocalResourceFixture.T0)).hasMessage("LOCAL_SCHEDULER_GRID_BINDING");
        verify(sampler,never()).claimLocalScheduler(any());
    }
    @Test void originalFourArgumentFixtureRemainsVersionOneFixedDelay() throws Exception {
        try(var h=new LocalResourceFixture.Harness(temp.resolve("old"),"c".repeat(64),"normal")) {
            h.tick();var n=phase("old","COMPLETED").getFirst();
            assertThat(n.path("version").asText()).isEqualTo("local-resource-schedule-v1");
            assertThat(n.has("cadence_anchor_at")).isFalse();
            assertThat(Instant.parse(n.path("next_due").asText()))
                    .isEqualTo(Instant.parse(n.path("completed_at").asText()).plusSeconds(10));
        }
    }
    @Test void gridStillRejectsInventedCompletionContext() throws Exception {
        try(var h=grid("context",LocalResourceFixture.T0,LocalResourceFixture.T0.minusSeconds(11))) {
            assertThatThrownBy(()->h.schedule.nextExecution(new SimpleTriggerContext(h.clock)))
                    .hasMessage("LOCAL_SCHEDULER_COMPLETION_CONTEXT");
        }
    }
}
