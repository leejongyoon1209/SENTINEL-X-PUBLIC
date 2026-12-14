package io.sentinelx.nexushr.auth.telemetry.v2.database;

import java.util.Locale;
import java.util.Set;

final class DatabaseTelemetryInfrastructurePolicy {
    private static final Set<String> EXCLUDED=Set.of("auth_telemetry_outbox","http_telemetry_outbox","http_telemetry_lifecycle","application_telemetry_outbox","application_telemetry_lifecycle","database_telemetry_outbox","system_resource_telemetry_outbox","flyway_schema_history");
    private DatabaseTelemetryInfrastructurePolicy(){}
    static boolean excluded(String sql){if(sql==null)return false;String lower=sql.toLowerCase(Locale.ROOT);for(String table:EXCLUDED)if(lower.matches("(?s).*\\b"+table+"\\b.*"))return true;return false;}
}
