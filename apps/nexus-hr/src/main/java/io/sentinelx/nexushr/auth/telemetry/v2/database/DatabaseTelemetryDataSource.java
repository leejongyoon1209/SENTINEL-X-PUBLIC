package io.sentinelx.nexushr.auth.telemetry.v2.database;

import java.io.PrintWriter;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.CallableStatement;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.logging.Logger;
import javax.sql.DataSource;

public final class DatabaseTelemetryDataSource implements DataSource {
    private final DataSource delegate;private final Supplier<DatabaseTelemetryObserver> observer;private final SqlNormalizer normalizer;
    DatabaseTelemetryDataSource(DataSource delegate,Supplier<DatabaseTelemetryObserver> observer,SqlNormalizer normalizer){this.delegate=delegate;this.observer=observer;this.normalizer=normalizer;}
    public static DataSource unwrapDelegate(DataSource dataSource){return dataSource instanceof DatabaseTelemetryDataSource wrapped?wrapped.delegate:dataSource;}
    @Override public Connection getConnection()throws java.sql.SQLException{return connection(delegate.getConnection());}
    @Override public Connection getConnection(String username,String password)throws java.sql.SQLException{return connection(delegate.getConnection(username,password));}
    private Connection connection(Connection raw){return (Connection)Proxy.newProxyInstance(raw.getClass().getClassLoader(),new Class<?>[]{Connection.class},new ConnectionHandler(raw));}
    private final class ConnectionHandler implements InvocationHandler{private final Connection connection;ConnectionHandler(Connection connection){this.connection=connection;}
        @Override public Object invoke(Object proxy,Method method,Object[] args)throws Throwable{try{Object result=method.invoke(connection,args);String name=method.getName();if(result instanceof PreparedStatement statement&&(name.equals("prepareStatement")||name.equals("prepareCall"))&&args!=null&&args.length>0&&args[0] instanceof String sql){if(!observer.get().enabled())return result;boolean excluded=DatabaseTelemetryInfrastructurePolicy.excluded(sql);return statement(statement,excluded?null:normalizer.normalize(sql),excluded);}if(result instanceof Statement statement&&name.equals("createStatement")){if(!observer.get().enabled())return result;return statement(statement,null,false);}return result;}catch(InvocationTargetException exception){throw exception.getTargetException();}}
    }
    private Statement statement(Statement raw,SqlNormalizer.Result prepared,boolean suppressed){Class<?> api=raw instanceof CallableStatement?CallableStatement.class:raw instanceof PreparedStatement?PreparedStatement.class:Statement.class;return (Statement)Proxy.newProxyInstance(raw.getClass().getClassLoader(),new Class<?>[]{api},new StatementHandler(raw,prepared,suppressed));}
    private final class StatementHandler implements InvocationHandler {
        private final Statement statement;
        private final SqlNormalizer.Result prepared;
        private final boolean suppressed;
        private SqlNormalizer.Result batchShape;
        private boolean batchMixed;
        private boolean batchInfrastructure;

        StatementHandler(Statement statement, SqlNormalizer.Result prepared, boolean suppressed) {
            this.statement = statement;
            this.prepared = prepared;
            this.suppressed = suppressed;
        }

        @Override public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            if (suppressed) return invokeDelegate(method, args);
            if (prepared == null && name.equals("addBatch") && args != null && args[0] instanceof String sql) {
                Object result = invokeDelegate(method, args);
                if (DatabaseTelemetryInfrastructurePolicy.excluded(sql)) {
                    batchInfrastructure = true;
                } else {
                    var shape = normalizer.normalize(sql);
                    if (batchShape == null) batchShape = shape;
                    else batchMixed |= !batchShape.equals(shape);
                }
                return result;
            }
            if (name.equals("clearBatch")) {
                Object result = invokeDelegate(method, args);
                clearBatchEvidence();
                return result;
            }
            if (!isExecute(name)) return invokeDelegate(method, args);

            boolean plainBatch = prepared == null && (name.equals("executeBatch") || name.equals("executeLargeBatch"));
            boolean ambiguous = plainBatch && (batchMixed || batchInfrastructure);
            SqlNormalizer.Result normalized = prepared;
            if (plainBatch) {
                if (batchShape == null) return invokeDelegate(method, args);
                // One execution can contain multiple SQL shapes. Never assign it a false fingerprint.
                normalized = ambiguous ? SqlNormalizer.Result.failed("OTHER") : batchShape;
            } else if (normalized == null && args != null && args.length > 0 && args[0] instanceof String sql) {
                if (DatabaseTelemetryInfrastructurePolicy.excluded(sql)) return invokeDelegate(method, args);
                normalized = normalizer.normalize(sql);
            }
            if (normalized == null) return invokeDelegate(method, args);

            DatabaseTelemetryObserver telemetry = null;
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap.Receipt opportunity = null;
            try { telemetry = observer.get(); opportunity = telemetry.opportunity(); }
            catch (RuntimeException ignored) {
                opportunity = io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap.Receipt.NONE;
            }
            long started = System.nanoTime();
            Object result = null;
            Throwable failure = null;
            try {
                result = invokeDelegate(method, args);
                return result;
            } catch (Throwable exception) {
                failure = exception;
                throw exception;
            } finally {
                if (plainBatch) clearBatchEvidence();
                try {
                    if(telemetry==null)telemetry=observer.get();
                    var completed=telemetry.completed(normalized, started, ambiguous ? null : result, failure, name);
                    if(opportunity!=null&&completed!=null)opportunity.bound(completed.eventTime(),completed.eventId());
                } catch (RuntimeException ignored) {
                    // The application/DB result remains authoritative.
                } finally {
                    if(opportunity!=null&&telemetry!=null)opportunity.incomplete(
                            io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap.Outcome.FAILED,telemetry.now());
                }
            }
        }

        private void clearBatchEvidence() {
            batchShape = null;
            batchMixed = false;
            batchInfrastructure = false;
        }
        private Object invokeDelegate(Method method,Object[] args)throws Throwable{try{return method.invoke(statement,args);}catch(InvocationTargetException exception){throw exception.getTargetException();}}
        private boolean isExecute(String name){return name.equals("execute")||name.equals("executeQuery")||name.equals("executeUpdate")||name.equals("executeLargeUpdate")||name.equals("executeBatch")||name.equals("executeLargeBatch");}
    }
    @Override public PrintWriter getLogWriter()throws java.sql.SQLException{return delegate.getLogWriter();}
    @Override public void setLogWriter(PrintWriter out)throws java.sql.SQLException{delegate.setLogWriter(out);}
    @Override public void setLoginTimeout(int seconds)throws java.sql.SQLException{delegate.setLoginTimeout(seconds);}
    @Override public int getLoginTimeout()throws java.sql.SQLException{return delegate.getLoginTimeout();}
    @Override public Logger getParentLogger()throws java.sql.SQLFeatureNotSupportedException{return delegate.getParentLogger();}
    @Override public <T>T unwrap(Class<T> iface)throws java.sql.SQLException{if(iface.isInstance(this))return iface.cast(this);return delegate.unwrap(iface);}
    @Override public boolean isWrapperFor(Class<?> iface)throws java.sql.SQLException{return iface.isInstance(this)||delegate.isWrapperFor(iface);}
    @Override public int hashCode(){return Objects.hashCode(delegate);}
    @Override public boolean equals(Object other){return this==other;}
}
