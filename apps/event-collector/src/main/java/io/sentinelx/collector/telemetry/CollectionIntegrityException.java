package io.sentinelx.collector.telemetry;

public final class CollectionIntegrityException extends RuntimeException {
    private final CaptureIdentityDiagnostic identityDiagnostic;
    public CollectionIntegrityException(String message) { super(message);identityDiagnostic=null; }
    public CollectionIntegrityException(String message, Throwable cause) { super(message, cause);identityDiagnostic=null; }
    CollectionIntegrityException(String message, Throwable cause, CaptureIdentityDiagnostic diagnostic) {
        super(message,cause);identityDiagnostic=diagnostic;
    }
    CaptureIdentityDiagnostic identityDiagnostic() {return identityDiagnostic;}
}
