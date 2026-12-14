package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.scheduling.support.SimpleTriggerContext;
import tools.jackson.databind.JsonNode;
import static org.assertj.core.api.Assertions.*;

class LocalResourceScheduleTests {
    @TempDir Path temp;
    LocalResourceFixture.Harness harness(String mode)throws Exception{return new LocalResourceFixture.Harness(temp.resolve("fixture"),"c".repeat(64),mode);}
    List<JsonNode> facts() throws Exception {
        try(var files=Files.list(temp.resolve("fixture/producer-facts"))){var result=new ArrayList<JsonNode>();
            for(var p:files.sorted().toList()){var n=new tools.jackson.databind.ObjectMapper().readTree(Files.readAllBytes(p));
                if(n.path("kind").asText().equals("SCHEDULER"))result.add(n.path("data"));}return result;}
    }
    long count(String phase)throws Exception{return facts().stream().filter(n->n.path("phase").asText().equals(phase)).count();}
    @Test void actual_spring_completion_and_next_due_use_return_not_sample_end() throws Exception {
        try(var h=harness("normal")){h.tick();var n=facts().stream().filter(x->x.path("phase").asText().equals("COMPLETED")).findFirst().orElseThrow();
            var end=Instant.parse(n.path("sample_end").asText());var complete=Instant.parse(n.path("completed_at").asText());
            assertThat(complete).isAfter(end);assertThat(Instant.parse(n.path("next_due").asText())).isEqualTo(complete.plusSeconds(10));
            assertThat(n.path("outcome").asText()).isEqualTo("OBSERVED");}
    }
    @Test void configured_due_or_registration_does_not_create_success() throws Exception {
        try(var h=harness("normal")){assertThat(count("PLANNED")).isEqualTo(1);assertThat(count("REGISTERED")).isEqualTo(1);
            assertThat(count("STARTED")).isZero();assertThat(count("COMPLETED")).isZero();}
    }
    @Test void delayed_invocation_preserves_real_due_and_started_time() throws Exception {
        try(var h=harness("normal")){h.scheduler.executor.tick(Duration.ofSeconds(3));var n=facts().stream().filter(x->x.path("phase").asText().equals("COMPLETED")).findFirst().orElseThrow();
            assertThat(Instant.parse(n.path("started_at").asText())).isEqualTo(LocalResourceSchedule.guardedDispatchAt(Instant.parse(n.path("due_at").asText())).plusSeconds(3));}
    }
    @Test void timer_early_by_four_milliseconds_still_preserves_real_due_and_completion() throws Exception {
        try(var h=harness("normal")){
            h.scheduler.executor.tick(Duration.ofMillis(-4));
            var n=facts().stream().filter(x->x.path("phase").asText().equals("COMPLETED")).findFirst().orElseThrow();
            var due=Instant.parse(n.path("due_at").asText());
            var completed=Instant.parse(n.path("completed_at").asText());
            assertThat(Instant.parse(n.path("started_at").asText())).isEqualTo(due.plusMillis(16));
            assertThat(Instant.parse(n.path("next_due").asText())).isEqualTo(completed.plusSeconds(10));
            assertThat(count("FAILED")).isZero();
        }
    }
    @Test void timer_before_logical_due_emits_failure_without_invocation_or_retry() throws Exception {
        try(var h=harness("normal")){
            h.tick();
            h.scheduler.executor.tick(Duration.ofMillis(-271));
            assertThat(count("FAILED")).isEqualTo(1);
            assertThat(count("STARTED")).isEqualTo(1);
            assertThat(count("COMPLETED")).isEqualTo(1);
            assertThat(h.scheduler.executor.items).isEmpty();
            assertThatThrownBy(h.schedule::stopForLocalPilot).hasMessage("R2_RESOURCE_QUIESCENCE_UNCONFIRMED");
        }
    }
    @Test void clock_recheck_holds_an_early_callback_until_the_actual_boundary() {
        var due=Instant.parse("2026-11-12T08:50:00Z");
        var clock=org.mockito.Mockito.mock(Clock.class);
        org.mockito.Mockito.when(clock.instant()).thenReturn(due.minusMillis(37),due.plusMillis(1));
        assertThat(LocalResourceSchedule.awaitLogicalDue(clock,due,"R2_TEST_EARLY")).isEqualTo(due.plusMillis(1));
    }
    @Test void journal_uses_its_own_clock_to_reject_a_checkpoint_before_the_boundary() throws Exception {
        try(var h=harness("normal")){
            var isolated=new io.sentinelx.research.localasof.LocalEvidenceJournal(
                    temp.resolve("checkpoint"),h.clock,h.producer.binding(),16);
            assertThatThrownBy(()->isolated.checkpoint(h.clock.instant().plusSeconds(1)))
                    .hasMessage("R2_PILOT_CHECKPOINT_EARLY");
            assertThat(Files.exists(temp.resolve("checkpoint/000001.json"))).isFalse();
        }
    }
    @Test void missing_invocation_remains_planned_and_never_completed() throws Exception {
        try(var h=harness("normal")){h.clock.advance(Duration.ofSeconds(30));assertThat(count("COMPLETED")).isZero();}
    }
    @Test void partial_metric_does_not_become_full_measurement_after_scheduler_completion() throws Exception {
        try(var h=harness("partial")){h.tick();assertThat(facts().stream().filter(x->x.path("phase").asText().equals("COMPLETED")).findFirst().orElseThrow().path("outcome").asText()).isEqualTo("PARTIAL");}
    }
    @Test void failed_measurement_is_distinct_from_returned_scheduler_invocation() throws Exception {
        try(var h=harness("failed")){h.tick();assertThat(facts().stream().filter(x->x.path("phase").asText().equals("COMPLETED")).findFirst().orElseThrow().path("outcome").asText()).isEqualTo("FAILED");}
    }
    @Test void stop_is_recorded_and_cancels_without_interrupting_or_retrying() throws Exception {
        try(var h=harness("normal")){h.schedule.close();h.schedule.close();assertThat(count("STOPPED")).isEqualTo(1);
            h.tick();assertThat(count("STARTED")).isZero();}
    }
    @Test void duplicate_default_annotated_task_is_rejected_instead_of_double_sampling() throws Exception {
        try(var h=harness("normal")){assertThatThrownBy(h.sampler::sample).hasMessage("LOCAL_SCHEDULER_DUPLICATE_DEFAULT_TASK");
            assertThat(count("STARTED")).isZero();assertThat(count("STOPPED")).isEqualTo(1);}
    }
    @Test void reschedule_enqueue_failure_is_observed_and_does_not_retry() throws Exception {
        try(var h=harness("normal")){h.scheduler.executor.rejectNext=true;
            assertThatThrownBy(h::tick).hasMessage("LOCAL_SCHEDULER_ENQUEUE_REJECTED");
            assertThat(count("COMPLETED")).isEqualTo(1);assertThat(count("FAILED")).isEqualTo(1);
            assertThat(h.scheduler.executor.items).isEmpty();}
    }
    @Test void body_error_has_failure_evidence_and_no_successful_completion() throws Exception {
        try(var h=harness("error")){h.tick();h.tick();h.tick();assertThat(count("FAILED")).isGreaterThanOrEqualTo(1);
            assertThat(count("COMPLETED")).isEqualTo(2);assertThat(h.scheduler.executor.items).isEmpty();}
    }
    @Test void source_registration_is_single_use() throws Exception {
        try(var h=harness("normal")){assertThatThrownBy(()->h.schedule.start(h.scheduler)).hasMessage("LOCAL_SCHEDULER_SINGLE_USE");}
    }
    @Test void resumed_or_invented_trigger_context_is_rejected() throws Exception {
        try(var h=harness("normal")){var context=new SimpleTriggerContext(h.clock);
            assertThatThrownBy(()->h.schedule.nextExecution(context)).hasMessage("LOCAL_SCHEDULER_COMPLETION_CONTEXT");
            assertThat(count("FAILED")).isEqualTo(1);}
    }
    @Test void different_clock_cannot_supply_scheduler_completion() throws Exception {
        try(var h=harness("normal")){assertThatThrownBy(()->h.schedule.nextExecution(new SimpleTriggerContext(Clock.systemUTC()))).hasMessage("LOCAL_SCHEDULER_CLOCK_BINDING");}
    }
    @Test void second_owner_cannot_attach_even_before_first_ready() throws Exception {
        try(var h=harness("normal")){assertThatThrownBy(()->new LocalResourceSchedule(h.sampler,h.clock,LocalResourceFixture.SCHEDULE,LocalResourceFixture.INSTANCE)).hasMessage("LOCAL_SCHEDULER_ALREADY_REGISTERED");}
    }
    @Test void raw_instance_identifier_is_rejected() throws Exception {
        try(var h=harness("normal")){assertThatThrownBy(()->new LocalResourceSchedule(h.sampler,h.clock,"test","synthetic-raw-hostname")).hasMessage("LOCAL_SCHEDULER_BINDING");}
    }
    @Test void default_registration_is_retained_unless_local_mode_is_explicit() {
        for(var setting:List.of(Map.of("enabled","true"),Map.of("enabled","true","local-evidence-scheduler","true"),Map.of("enabled","false"))) {
            try(var context=new org.springframework.context.annotation.AnnotationConfigApplicationContext()) {
                Map<String,Object> properties=new HashMap<>();setting.forEach((k,v)->properties.put("nexus.telemetry-v2.system-resource-publication."+k,v));
                context.getEnvironment().getPropertySources().addFirst(new org.springframework.core.env.MapPropertySource("synthetic",properties));
                context.registerBean(SystemResourceSampler.class,()->org.mockito.Mockito.mock(SystemResourceSampler.class));
                context.register(DefaultSystemResourceSchedule.class);context.refresh();
                assertThat(context.getBeansOfType(DefaultSystemResourceSchedule.class)).hasSize(setting.equals(Map.of("enabled","true"))?1:0);
            }
        }
    }
    @Test void default_wrapper_keeps_original_sampler_call_and_ten_second_setting() throws Exception {
        var sampler=org.mockito.Mockito.mock(SystemResourceSampler.class);new DefaultSystemResourceSchedule(sampler).sample();
        org.mockito.Mockito.verify(sampler).sample();
        assertThat(DefaultSystemResourceSchedule.class.getDeclaredMethod("sample").getAnnotation(org.springframework.scheduling.annotation.Scheduled.class).fixedDelayString())
                .isEqualTo("${nexus.telemetry-v2.system-resource-publication.sample-interval:PT10S}");
    }
}
