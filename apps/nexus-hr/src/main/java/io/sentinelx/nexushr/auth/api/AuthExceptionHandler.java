package io.sentinelx.nexushr.auth.api;

import io.sentinelx.nexushr.auth.application.AuthenticationRejectedException;
import io.sentinelx.nexushr.auth.application.InvalidSessionTokenException;
import io.sentinelx.nexushr.auth.application.SecurityPolicyRateLimitedException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class AuthExceptionHandler {
    @ExceptionHandler(SecurityPolicyRateLimitedException.class)
    ResponseEntity<ApiError> rateLimited(SecurityPolicyRateLimitedException exception, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header("Retry-After", String.valueOf(exception.retryAfterSeconds()))
                .body(new ApiError("RATE_LIMITED_BY_SECURITY_POLICY", "Login rate limit exceeded", requestId(request)));
    }

    @ExceptionHandler(AuthenticationRejectedException.class)
    ResponseEntity<ApiError> authenticationRejected(AuthenticationRejectedException exception, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new ApiError("INVALID_CREDENTIALS", "Invalid credentials", requestId(request)));
    }

    @ExceptionHandler(InvalidSessionTokenException.class)
    ResponseEntity<ApiError> invalidRefreshToken(InvalidSessionTokenException exception, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new ApiError("INVALID_REFRESH_TOKEN", "Invalid refresh token", requestId(request)));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<ApiError> invalidRequest(MethodArgumentNotValidException exception, HttpServletRequest request) {
        return ResponseEntity.badRequest()
                .body(new ApiError("INVALID_REQUEST", "Request validation failed", requestId(request)));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<ApiError> malformedRequest(HttpMessageNotReadableException exception, HttpServletRequest request) {
        return ResponseEntity.badRequest()
                .body(new ApiError("INVALID_REQUEST", "Request body is invalid", requestId(request)));
    }

    private String requestId(HttpServletRequest request) {
        return String.valueOf(request.getAttribute("requestId"));
    }
}
