package io.sentinelx.collector.telemetry;

import java.util.Map;

/** Closed diagnostic vocabulary: never includes Throwable messages, endpoints or credentials. */
record CaptureIdentityDiagnostic(Phase phase,Category category,long elapsedNanos,long budgetNanos) {
    enum Phase { CONFIGURATION, ADMIN_CREATE, CLUSTER, TOPICS, AUTHORITY, ADMIN_CLOSE, CONSUMER_CREATE }
    enum Category { DEADLINE, KAFKA_TIMEOUT, TLS, AUTHENTICATION, AUTHORIZATION, CONFIGURATION, CONNECTION,
        INTERRUPTED, FUTURE_FAILURE, UNEXPECTED_RUNTIME, MISSING_IDENTITY, IDENTITY_MISMATCH, AUTHORITY_REJECTED }
    Map<String,Object> fields() {
        return Map.of("phase",phase.name(),"cause_category",category.name(),
            "elapsed_nanos",Math.max(0,elapsedNanos),"budget_nanos",Math.max(0,budgetNanos),
            "request_timeout_ms",KafkaCaptureInput.ADMIN_REQUEST_MILLIS,"api_timeout_ms",KafkaCaptureInput.IDENTITY_MILLIS);
    }
    static Category classify(Throwable error) {
        boolean future=false;
        for(int i=0;i<16 && error!=null;i++) {
            if(error instanceof InterruptedException)return Category.INTERRUPTED;
            if(error instanceof java.util.concurrent.TimeoutException)return Category.DEADLINE;
            if(error instanceof org.apache.kafka.common.errors.TimeoutException)return Category.KAFKA_TIMEOUT;
            if(error instanceof javax.net.ssl.SSLException || error instanceof java.security.cert.CertificateException
                    || error instanceof org.apache.kafka.common.errors.SslAuthenticationException)return Category.TLS;
            if(error instanceof org.apache.kafka.common.errors.AuthorizationException)return Category.AUTHORIZATION;
            if(error instanceof org.apache.kafka.common.errors.AuthenticationException)return Category.AUTHENTICATION;
            if(error instanceof org.apache.kafka.common.config.ConfigException
                    || error instanceof org.apache.kafka.common.errors.InvalidConfigurationException)return Category.CONFIGURATION;
            if(error instanceof java.security.NoSuchAlgorithmException || error instanceof java.security.KeyStoreException
                    || error instanceof java.security.UnrecoverableKeyException || error instanceof java.io.FileNotFoundException)
                return Category.CONFIGURATION;
            if(error instanceof java.net.SocketException || error instanceof java.net.UnknownHostException
                    || error instanceof org.apache.kafka.common.errors.NetworkException)return Category.CONNECTION;
            future|=error instanceof java.util.concurrent.ExecutionException || error instanceof java.util.concurrent.CompletionException;
            error=error.getCause();
        }
        return future?Category.FUTURE_FAILURE:Category.UNEXPECTED_RUNTIME;
    }
}
