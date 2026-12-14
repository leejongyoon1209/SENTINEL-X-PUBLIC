package io.sentinelx.collector.telemetry;

import java.lang.reflect.*;
import java.sql.*;
import java.util.*;
import java.util.logging.Logger;

/** TEST JAR ONLY. DriverManager boundary for the actual stdio fixture helper.
 * Never opens sockets. The test classpath deliberately excludes PostgreSQL's driver.
 */
public final class OwnerOfflineJdbcDriver implements Driver {
    static {try {DriverManager.registerDriver(new OwnerOfflineJdbcDriver());}catch(SQLException e){throw new ExceptionInInitializerError(e);}}
    public boolean acceptsURL(String url){return url.startsWith("jdbc:postgresql://localhost:2/SYNTHETIC?");}
    public Connection connect(String url,Properties properties) throws SQLException {
        if(!acceptsURL(url))throw new SQLException("SYNTHETIC_URL_ONLY");
        boolean[] revoked={false};
        return proxy(Connection.class,(object,method,args)->switch(method.getName()) {
            case "prepareStatement" -> statement((String)args[0],revoked);
            case "commit" -> {
                if(Boolean.getBoolean("sentinel.offline.commitUnknown"))throw new SQLException("SYNTHETIC_COMMIT_UNKNOWN");
                yield null;
            }
            case "setTransactionIsolation", "setAutoCommit", "setReadOnly", "rollback", "close" -> null;
            case "isClosed" -> false;
            default -> throw new UnsupportedOperationException("SYNTHETIC_CONNECTION_METHOD_"+method.getName());
        });
    }
    private static PreparedStatement statement(String sql,boolean[] revoked) {
        var parameters=new HashMap<Integer,Object>();
        return proxy(PreparedStatement.class,(object,method,args)->switch(method.getName()) {
            case "setObject", "setString" -> {parameters.put((Integer)args[0],args[1]);yield null;}
            case "setQueryTimeout", "setMaxRows", "close" -> null;
            case "executeQuery" -> {
                if(!"20000000-0000-4000-8000-000000000001".equals(String.valueOf(parameters.get(1))))throw new SQLException("SYNTHETIC_SCOPE");
                List<String> labels;List<List<String>> rows;
                if(sql.equals("SELECT tenant_key, status FROM tenants WHERE id = ? FOR UPDATE")) {
                    labels=List.of("tenant_key","status");rows=List.of(List.of("research","ACTIVE"));
                } else if(sql.equals("SELECT normalized_email FROM nexus_users WHERE tenant_id = ? FOR SHARE")) {
                    labels=List.of("normalized_email");rows=List.of(List.of("research@example.test"));
                } else if(sql.equals("SELECT id, tenant_key, status FROM tenants WHERE id = ? AND tenant_key = ?")) {
                    if(!"research".equals(parameters.get(2)))throw new SQLException("SYNTHETIC_TENANT_KEY");
                    labels=List.of("id","tenant_key","status");rows=List.of(List.of("20000000-0000-4000-8000-000000000001","research","ACTIVE"));
                } else if(sql.equals("SELECT id, normalized_email, role, account_status FROM nexus_users WHERE tenant_id = ? ORDER BY normalized_email")) {
                    labels=List.of("id","normalized_email","role","account_status");rows=List.of(List.of("research-user","research@example.test","EMPLOYEE","ACTIVE"));
                } else if(sql.equals("SELECT id, user_id, status FROM token_sessions WHERE tenant_id = ? ORDER BY id")) {
                    labels=List.of("id","user_id","status");rows=List.of(List.of("research-session","research-user",revoked[0]?"REVOKED":"ACTIVE"));
                } else throw new SQLException("SYNTHETIC_SQL_REJECTED");
                yield rows(labels,rows);
            }
            case "executeUpdate" -> {
                if(!sql.equals("UPDATE token_sessions SET status = 'REVOKED', revoked_at = CURRENT_TIMESTAMP, revocation_reason = ? WHERE tenant_id = ? AND status = 'ACTIVE'")
                    ||!"F1_RESEARCH_RESET".equals(parameters.get(1))
                    ||!"20000000-0000-4000-8000-000000000001".equals(String.valueOf(parameters.get(2))))throw new SQLException("SYNTHETIC_RESET_SCOPE");
                revoked[0]=true;yield 1;
            }
            default -> throw new UnsupportedOperationException("SYNTHETIC_STATEMENT_METHOD_"+method.getName());
        });
    }
    private static ResultSet rows(List<String> labels,List<List<String>> rows) {
        int[] at={-1};
        return proxy(ResultSet.class,(object,method,args)->switch(method.getName()) {
            case "next" -> ++at[0]<rows.size();
            case "getString" -> rows.get(at[0]).get(args[0] instanceof Integer index?index-1:labels.indexOf((String)args[0]));
            case "getMetaData" -> proxy(ResultSetMetaData.class,(o,m,a)->switch(m.getName()) {
                case "getColumnCount" -> labels.size();
                case "getColumnLabel" -> labels.get((Integer)a[0]-1);
                default -> throw new UnsupportedOperationException();
            });
            case "close" -> null;
            default -> throw new UnsupportedOperationException("SYNTHETIC_RESULT_METHOD_"+method.getName());
        });
    }
    private static <T>T proxy(Class<T> type,InvocationHandler handler) {return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},handler));}
    public DriverPropertyInfo[] getPropertyInfo(String url,Properties properties){return new DriverPropertyInfo[0];}
    public int getMajorVersion(){return 1;} public int getMinorVersion(){return 0;}
    public boolean jdbcCompliant(){return false;}
    public Logger getParentLogger(){return Logger.getLogger("SYNTHETIC_OFFLINE_ONLY");}
}
