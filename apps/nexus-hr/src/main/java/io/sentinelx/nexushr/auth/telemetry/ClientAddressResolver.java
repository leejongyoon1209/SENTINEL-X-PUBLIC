package io.sentinelx.nexushr.auth.telemetry;

import jakarta.servlet.http.HttpServletRequest;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@EnableConfigurationProperties(ClientAddressProperties.class)
public class ClientAddressResolver {
    private static final String UNKNOWN_ADDRESS = "0.0.0.0";
    private final List<Cidr> trustedProxies;

    public ClientAddressResolver(ClientAddressProperties properties) {
        trustedProxies = parseCidrs(properties.trustedProxyCidrs());
    }

    public String resolve(HttpServletRequest request) {
        return resolveCanonical(request).orElse(UNKNOWN_ADDRESS);
    }

    public Optional<String> resolveCanonical(HttpServletRequest request) {
        Optional<ParsedAddress> direct = parseAddress(request.getRemoteAddr());
        if (direct.isEmpty()) {
            return Optional.empty();
        }
        if (!isTrusted(direct.get())) {
            return Optional.of(direct.get().canonical());
        }

        Optional<ParsedAddress> forwarded = parseSingleForwarded(request.getHeader("X-Forwarded-For"));
        if (forwarded.isEmpty()) {
            forwarded = parseSingleForwarded(request.getHeader("X-Real-IP"));
        }
        return Optional.of(forwarded.map(ParsedAddress::canonical).orElse(direct.get().canonical()));
    }

    public boolean isTrustedPeer(HttpServletRequest request) {
        return parseAddress(request.getRemoteAddr()).filter(this::isTrusted).isPresent();
    }

    private boolean isTrusted(ParsedAddress address) {
        return trustedProxies.stream().anyMatch(cidr -> cidr.contains(address.bytes()));
    }

    private static Optional<ParsedAddress> parseSingleForwarded(String value) {
        if (value == null || value.isBlank() || value.contains(",")) {
            return Optional.empty();
        }
        return parseAddress(value.trim());
    }

    private static List<Cidr> parseCidrs(String configured) {
        if (configured.isBlank()) {
            return List.of();
        }
        List<Cidr> result = new ArrayList<>();
        for (String value : configured.split(",")) {
            String cidr = value.trim();
            if (!cidr.isEmpty()) {
                result.add(Cidr.parse(cidr));
            }
        }
        return List.copyOf(result);
    }

    public static Optional<String> canonicalAddress(String value) {
        return parseAddress(value).map(ParsedAddress::canonical);
    }

    private static Optional<ParsedAddress> parseAddress(String value) {
        if (value == null || value.isBlank()) {
            return Optional.empty();
        }
        String candidate = value.trim();
        byte[] ipv4 = parseIpv4(candidate);
        if (ipv4 != null) {
            return Optional.of(new ParsedAddress(ipv4, ipv4ToString(ipv4)));
        }
        if (!candidate.contains(":") || !candidate.matches("^[0-9A-Fa-f:]+$")) {
            return Optional.empty();
        }
        try {
            InetAddress address = InetAddress.getByName(candidate);
            if (!(address instanceof Inet6Address)) {
                return Optional.empty();
            }
            byte[] bytes = address.getAddress();
            return Optional.of(new ParsedAddress(bytes, ipv6ToString(bytes)));
        } catch (UnknownHostException exception) {
            return Optional.empty();
        }
    }

    private static byte[] parseIpv4(String value) {
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] result = new byte[4];
        for (int index = 0; index < parts.length; index++) {
            if (!parts[index].matches("0|[1-9][0-9]{0,2}")) {
                return null;
            }
            int parsed;
            try {
                parsed = Integer.parseInt(parts[index]);
            } catch (NumberFormatException exception) {
                return null;
            }
            if (parsed > 255) {
                return null;
            }
            result[index] = (byte) parsed;
        }
        return result;
    }

    private static String ipv4ToString(byte[] bytes) {
        return (bytes[0] & 0xff) + "." + (bytes[1] & 0xff) + "." + (bytes[2] & 0xff) + "." + (bytes[3] & 0xff);
    }

    private static String ipv6ToString(byte[] bytes) {
        int[] groups = new int[8];
        for (int index = 0; index < groups.length; index++) {
            groups[index] = ((bytes[index * 2] & 0xff) << 8) | (bytes[index * 2 + 1] & 0xff);
        }
        int bestStart = -1;
        int bestLength = 0;
        for (int index = 0; index < groups.length;) {
            if (groups[index] != 0) {
                index++;
                continue;
            }
            int end = index;
            while (end < groups.length && groups[end] == 0) {
                end++;
            }
            if (end - index > bestLength && end - index >= 2) {
                bestStart = index;
                bestLength = end - index;
            }
            index = end;
        }
        StringBuilder result = new StringBuilder();
        for (int index = 0; index < groups.length; index++) {
            if (index == bestStart) {
                result.append("::");
                index += bestLength - 1;
                continue;
            }
            if (!result.isEmpty() && result.charAt(result.length() - 1) != ':') {
                result.append(':');
            }
            result.append(Integer.toHexString(groups[index]));
        }
        return result.toString();
    }

    private record ParsedAddress(byte[] bytes, String canonical) {}

    private record Cidr(byte[] network, int prefixLength) {
        private static Cidr parse(String value) {
            String[] parts = value.split("/", -1);
            if (parts.length != 2) {
                throw new IllegalArgumentException("Trusted proxy CIDR must include a prefix length");
            }
            ParsedAddress address = parseAddress(parts[0])
                    .orElseThrow(() -> new IllegalArgumentException("Trusted proxy CIDR has an invalid address"));
            int prefix;
            try {
                prefix = Integer.parseInt(parts[1]);
            } catch (NumberFormatException exception) {
                throw new IllegalArgumentException("Trusted proxy CIDR has an invalid prefix length", exception);
            }
            if (prefix < 0 || prefix > address.bytes().length * 8) {
                throw new IllegalArgumentException("Trusted proxy CIDR prefix length is out of range");
            }
            byte[] network = Arrays.copyOf(address.bytes(), address.bytes().length);
            applyMask(network, prefix);
            return new Cidr(network, prefix);
        }

        private boolean contains(byte[] address) {
            if (address.length != network.length) {
                return false;
            }
            byte[] masked = Arrays.copyOf(address, address.length);
            applyMask(masked, prefixLength);
            return Arrays.equals(network, masked);
        }

        private static void applyMask(byte[] address, int prefix) {
            int completeBytes = prefix / 8;
            int remainingBits = prefix % 8;
            if (remainingBits != 0 && completeBytes < address.length) {
                address[completeBytes] &= (byte) (0xff << (8 - remainingBits));
                completeBytes++;
            }
            Arrays.fill(address, completeBytes, address.length, (byte) 0);
        }
    }
}
