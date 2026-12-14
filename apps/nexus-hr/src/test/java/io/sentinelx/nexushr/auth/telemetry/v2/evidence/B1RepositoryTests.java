package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

import io.sentinelx.nexushr.auth.telemetry.v2.publication.AuthTelemetryOutboxRepository;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.simple.JdbcClient;

class B1RepositoryTests {
    @Test void operationalCountersBindRunWithoutChangingLegacyCounts() throws Exception {
        for(Class<?> type:java.util.List.of(AuthTelemetryOutboxRepository.class,
                io.sentinelx.nexushr.auth.telemetry.v2.http.HttpTelemetryOutboxRepository.class)) {
            var jdbc=mock(JdbcClient.class);
            var statement=mock(JdbcClient.StatementSpec.class,RETURNS_SELF);
            var query=mock(JdbcClient.MappedQuerySpec.class);
            when(jdbc.sql(anyString())).thenReturn(statement);
            doReturn(query).when(statement).query(org.mockito.ArgumentMatchers.any(org.springframework.jdbc.core.RowMapper.class));
            var constructor=type.getDeclaredConstructor(JdbcClient.class);constructor.setAccessible(true);
            var repository=constructor.newInstance(jdbc);UUID run=UUID.randomUUID();
            var counts=type.getDeclaredMethod("counts",UUID.class);counts.setAccessible(true);counts.invoke(repository,run);
            var sql=ArgumentCaptor.forClass(String.class);verify(jdbc).sql(sql.capture());
            assertThat(sql.getValue()).contains("WHERE collection_run_id=:run");verify(statement).param("run",run);
            clearInvocations(jdbc,statement);
            var legacy=type.getDeclaredMethod("counts");legacy.setAccessible(true);legacy.invoke(repository);
            verify(jdbc).sql(sql.capture());assertThat(sql.getValue()).doesNotContain("WHERE collection_run_id=:run");
            verify(statement,never()).param(eq("run"),any(UUID.class));
        }
    }
    @Test void additionalSourceIdentityQueriesBindRunTopicAndKey() throws Exception {
        for(Class<?> type : java.util.List.of(
                io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryOutboxRepository.class,
                io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetryOutboxRepository.class,
                io.sentinelx.nexushr.auth.telemetry.v2.resource.SystemResourceTelemetryOutboxRepository.class)) {
            var jdbc=mock(JdbcClient.class);
            var statement=mock(JdbcClient.StatementSpec.class,RETURNS_SELF);
            @SuppressWarnings("unchecked") JdbcClient.MappedQuerySpec<Integer> matches=mock(JdbcClient.MappedQuerySpec.class);
            when(jdbc.sql(anyString())).thenReturn(statement);
            when(statement.query(Integer.class)).thenReturn(matches);
            when(matches.single()).thenReturn(0);
            var repository=type.getConstructor(JdbcClient.class).newInstance(jdbc);
            var insert=type.getDeclaredMethod("insert",UUID.class,UUID.class,String.class,String.class,Instant.class);
            insert.setAccessible(true);
            assertThatThrownBy(()->insert.invoke(repository,UUID.randomUUID(),UUID.randomUUID(),"synthetic-key","synthetic-payload",Instant.EPOCH))
                    .isInstanceOf(java.lang.reflect.InvocationTargetException.class).hasCauseInstanceOf(IllegalStateException.class);
            var sql=ArgumentCaptor.forClass(String.class);verify(jdbc,times(2)).sql(sql.capture());
            assertThat(sql.getAllValues().get(1)).contains("collection_run_id=:run","topic=:topic","partition_key=:key","payload_sha256=:hash","payload=:payload");
        }
    }
    @Test void exactSameIdentityRetrySucceedsButConflictingRunOrPayloadIsRejected() {
        var jdbc = mock(JdbcClient.class);
        var statement = mock(JdbcClient.StatementSpec.class, RETURNS_SELF);
        @SuppressWarnings("unchecked")
        JdbcClient.MappedQuerySpec<Integer> matches = mock(JdbcClient.MappedQuerySpec.class);
        when(jdbc.sql(anyString())).thenReturn(statement);
        when(statement.query(Integer.class)).thenReturn(matches);
        when(matches.single()).thenReturn(1, 1, 0);
        var repository = new AuthTelemetryOutboxRepository(jdbc);
        UUID id = UUID.randomUUID(), run = UUID.randomUUID();
        var at = Instant.parse("2026-10-15T00:00:00Z");
        repository.insert(id, run, "sentinel.telemetry.v2.auth", "1".repeat(32), "synthetic", at);
        repository.insert(id, run, "sentinel.telemetry.v2.auth", "1".repeat(32), "synthetic", at);
        assertThatThrownBy(() -> repository.insert(id, UUID.randomUUID(), "sentinel.telemetry.v2.auth", "1".repeat(32), "changed", at))
                .hasMessage("conflicting AUTH telemetry event identity");
        var sql = ArgumentCaptor.forClass(String.class);
        verify(jdbc, times(6)).sql(sql.capture());
        assertThat(sql.getAllValues().get(1)).contains("collection_run_id=:run", "topic=:topic", "partition_key=:key", "payload=:payload");
        verify(statement, times(4)).param("run", run);
    }

    @Test void runSelectionUsesBoundParametersAndRefusesUnboundedWork() {
        var jdbc = mock(JdbcClient.class);
        var statement = mock(JdbcClient.StatementSpec.class, RETURNS_SELF);
        @SuppressWarnings("unchecked")
        JdbcClient.MappedQuerySpec<UUID> ids = mock(JdbcClient.MappedQuerySpec.class);
        when(jdbc.sql(anyString())).thenReturn(statement);
        when(statement.query(UUID.class)).thenReturn(ids);
        when(ids.list()).thenReturn(java.util.List.of());
        var repository = new AuthTelemetryOutboxRepository(jdbc);
        UUID run = UUID.randomUUID();
        repository.pendingIds(run, Instant.EPOCH, 10);
        verify(statement).param("run", run);
        var sql = ArgumentCaptor.forClass(String.class);
        verify(jdbc).sql(sql.capture());
        assertThat(sql.getValue()).contains("collection_run_id=:run", "LIMIT :limit");
        assertThatThrownBy(() -> repository.pendingIds(run, Instant.EPOCH, 4097)).hasMessage("B1_SELECTION_SCOPE");
    }
}
