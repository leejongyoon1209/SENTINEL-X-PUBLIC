package io.sentinelx.core.console;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice(assignableTypes = SecurityConsoleController.class)
public class SecurityConsoleExceptionHandler {
    @ExceptionHandler(CampaignNotFoundException.class)
    ResponseEntity<Map<String, String>> notFound(CampaignNotFoundException exception, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of(
                "code", "CAMPAIGN_NOT_FOUND",
                "message", "Security campaign was not found",
                "requestId", requestId(request)));
    }

    @ExceptionHandler(ConstraintViolationException.class)
    ResponseEntity<Map<String, String>> invalidPagination(ConstraintViolationException exception, HttpServletRequest request) {
        return ResponseEntity.badRequest().body(Map.of(
                "code", "INVALID_REQUEST",
                "message", "Pagination parameters are invalid",
                "requestId", requestId(request)));
    }

    private static String requestId(HttpServletRequest request) {
        Object value = request.getAttribute("requestId");
        return value == null ? "unavailable" : value.toString();
    }
}
