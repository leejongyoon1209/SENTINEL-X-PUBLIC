package io.sentinelx.nexushr.auth.telemetry.v2.http;

import jakarta.servlet.http.HttpServletRequest;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Numeric query shape for the opt-in local F2 catalog; never retains names or values. */
final class F2QueryStructure {
    private static final String PREFIX = "/api/v1/lab/f2/";
    private static final int MAX_QUERY_LENGTH = 65536;
    private static final int MAX_PARAMETERS = 64;
    private static final int MAX_VALUE_LENGTH = 4096;

    private F2QueryStructure() {}

    static Result inspect(HttpServletRequest request, String resolvedRoute) {
        if (!"GET".equals(request.getMethod()) || !resolvedRoute.startsWith(PREFIX)) return null;
        String query = request.getQueryString();
        if (query != null && query.length() > MAX_QUERY_LENGTH) return new Result("FAILED_COLLECTION", null);
        if (query == null || query.isEmpty()) return new Result("OBSERVED", new Summary(
                0, false, 0, 0, 0, 0, 0, false, 0, 0, 0, 0));
        String[] parts = query.split("&", -1);
        int[] lengths = new int[Math.min(parts.length, MAX_PARAMETERS)];
        int nonEmpty = 0, total = 0, alpha = 0, digit = 0, whitespace = 0, symbol = 0;
        for (int index = 0; index < lengths.length; index++) {
            String part = parts[index];
            int separator = part.indexOf('=');
            String value;
            try {
                value = URLDecoder.decode(separator < 0 ? "" : part.substring(separator + 1), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException exception) {
                return new Result("FAILED_COLLECTION", null);
            }
            int length = value.length();
            if (length > MAX_VALUE_LENGTH) return new Result("FAILED_COLLECTION", null);
            lengths[index] = length;
            if (length > 0) nonEmpty++;
            total += length;
            for (int i = 0; i < length; i++) {
                char character = value.charAt(i);
                if (Character.isLetter(character)) alpha++;
                else if (Character.isDigit(character)) digit++;
                else if (Character.isWhitespace(character)) whitespace++;
                else symbol++;
            }
        }
        Arrays.sort(lengths);
        int count = lengths.length;
        return new Result("OBSERVED", new Summary(count, parts.length > MAX_PARAMETERS, nonEmpty,
                count == 0 ? 0 : lengths[0], count == 0 ? 0 : lengths[(count - 1) / 2],
                count == 0 ? 0 : lengths[count - 1], Math.min(total, MAX_QUERY_LENGTH),
                total > MAX_QUERY_LENGTH, alpha, digit, whitespace, symbol));
    }

    record Result(String state, Summary summary) {}
    record Summary(int count, boolean countOverflow, int nonEmptyCount, int minLength,
            int medianLength, int maxLength, int totalLength, boolean totalLengthOverflow,
            int alpha, int digit, int whitespace, int symbol) {}
}
