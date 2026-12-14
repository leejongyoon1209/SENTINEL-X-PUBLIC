package io.sentinelx.core.campaign;

public class DetectionRejectedException extends RuntimeException {
    public DetectionRejectedException(String message) {
        super(message);
    }

    public DetectionRejectedException(String message, Throwable cause) {
        super(message, cause);
    }
}
