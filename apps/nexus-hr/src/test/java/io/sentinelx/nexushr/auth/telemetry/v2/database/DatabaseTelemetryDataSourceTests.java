package io.sentinelx.nexushr.auth.telemetry.v2.database;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import java.sql.Connection;import java.sql.PreparedStatement;import java.sql.SQLException;import javax.sql.DataSource;import org.junit.jupiter.api.Test;

class DatabaseTelemetryDataSourceTests{
    @Test void bindValuesAreNeverObservedAndTelemetryFailureDoesNotChangeSuccess()throws Exception{
        DataSource raw=mock(DataSource.class);Connection connection=mock(Connection.class);PreparedStatement statement=mock(PreparedStatement.class);DatabaseTelemetryObserver observer=mock(DatabaseTelemetryObserver.class);
        when(raw.getConnection()).thenReturn(connection);when(connection.prepareStatement(anyString())).thenReturn(statement);when(observer.enabled()).thenReturn(true);when(statement.executeUpdate()).thenReturn(1);doThrow(new RuntimeException("telemetry-only")).when(observer).completed(any(),anyLong(),any(),isNull(),eq("executeUpdate"));
        var wrapped=new DatabaseTelemetryDataSource(raw,()->observer,new SqlNormalizer());try(var c=wrapped.getConnection();var s=c.prepareStatement("UPDATE users SET email=? WHERE id=?")){s.setString(1,"RAW_EMAIL_SENTINEL");s.setString(2,"RAW_EMPLOYEE_ID_SENTINEL");assertThat(s.executeUpdate()).isEqualTo(1);}
        verify(statement).setString(1,"RAW_EMAIL_SENTINEL");verify(observer).completed(argThat(n->n.fingerprint()!=null&&n.fingerprint().length()==64),anyLong(),eq(1),isNull(),eq("executeUpdate"));
    }
    @Test void originalSqlExceptionIsPreserved()throws Exception{DataSource raw=mock(DataSource.class);Connection connection=mock(Connection.class);PreparedStatement statement=mock(PreparedStatement.class);DatabaseTelemetryObserver observer=mock(DatabaseTelemetryObserver.class);SQLException original=new SQLException("RAW_SQL_SENTINEL","23505");when(raw.getConnection()).thenReturn(connection);when(connection.prepareStatement(anyString())).thenReturn(statement);when(observer.enabled()).thenReturn(true);when(statement.executeUpdate()).thenThrow(original);var wrapped=new DatabaseTelemetryDataSource(raw,()->observer,new SqlNormalizer());try(var c=wrapped.getConnection();var s=c.prepareStatement("INSERT INTO t VALUES (?)")){assertThatThrownBy(s::executeUpdate).isSameAs(original);}verify(observer).completed(any(),anyLong(),isNull(),same(original),eq("executeUpdate"));}
    @Test void disabledTelemetryReturnsDriverStatementWithoutProxying()throws Exception{DataSource raw=mock(DataSource.class);Connection connection=mock(Connection.class);PreparedStatement statement=mock(PreparedStatement.class);DatabaseTelemetryObserver observer=mock(DatabaseTelemetryObserver.class);when(raw.getConnection()).thenReturn(connection);when(connection.prepareStatement(anyString())).thenReturn(statement);when(observer.enabled()).thenReturn(false);var wrapped=new DatabaseTelemetryDataSource(raw,()->observer,new SqlNormalizer());try(var c=wrapped.getConnection()){assertThat(c.prepareStatement("select 1")).isSameAs(statement);}verify(observer,never()).completed(any(),anyLong(),any(),any(),anyString());}
}
