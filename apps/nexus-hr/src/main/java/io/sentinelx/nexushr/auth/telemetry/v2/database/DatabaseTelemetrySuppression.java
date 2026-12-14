package io.sentinelx.nexushr.auth.telemetry.v2.database;

public final class DatabaseTelemetrySuppression {
    private static final ThreadLocal<Integer> DEPTH=ThreadLocal.withInitial(()->0);
    private DatabaseTelemetrySuppression(){}
    public static boolean active(){return DEPTH.get()>0;}
    public static Scope open(){DEPTH.set(DEPTH.get()+1);return new Scope();}
    public static final class Scope implements AutoCloseable{private boolean closed;
        @Override public void close(){if(closed)return;int next=DEPTH.get()-1;if(next==0)DEPTH.remove();else DEPTH.set(next);closed=true;}}
}
