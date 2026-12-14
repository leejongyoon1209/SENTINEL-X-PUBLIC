package io.sentinelx.core.campaign;

import java.net.Inet6Address;
import java.net.InetAddress;

public final class IpAddresses {
    private IpAddresses() {}

    public static String canonical(String value) {
        if (value == null || value.isBlank() || value.contains("/") || value.contains(",")) {
            throw new IllegalArgumentException("invalid source IP");
        }
        if (value.indexOf(':') >= 0) {
            try {
                InetAddress address = InetAddress.getByName(value);
                if (!(address instanceof Inet6Address)) throw new IllegalArgumentException("invalid IPv6 address");
                return ipv6ToString(address.getAddress());
            } catch (Exception exception) {
                throw new IllegalArgumentException("invalid IPv6 address", exception);
            }
        }
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) throw new IllegalArgumentException("invalid IPv4 address");
        StringBuilder canonical = new StringBuilder();
        for (int index = 0; index < parts.length; index++) {
            if (!parts[index].matches("[0-9]{1,3}")) throw new IllegalArgumentException("invalid IPv4 address");
            int octet = Integer.parseInt(parts[index]);
            if (octet > 255) throw new IllegalArgumentException("invalid IPv4 address");
            if (index > 0) canonical.append('.');
            canonical.append(octet);
        }
        return canonical.toString();
    }

    private static String ipv6ToString(byte[] bytes) {
        int[] groups = new int[8];
        for (int index = 0; index < groups.length; index++) {
            groups[index] = ((bytes[index * 2] & 0xff) << 8) | (bytes[index * 2 + 1] & 0xff);
        }
        int bestStart = -1;
        int bestLength = 0;
        for (int index = 0; index < groups.length;) {
            if (groups[index] != 0) { index++; continue; }
            int end = index;
            while (end < groups.length && groups[end] == 0) end++;
            if (end - index > bestLength && end - index >= 2) { bestStart = index; bestLength = end - index; }
            index = end;
        }
        StringBuilder result = new StringBuilder();
        for (int index = 0; index < groups.length; index++) {
            if (index == bestStart) { result.append("::"); index += bestLength - 1; continue; }
            if (!result.isEmpty() && result.charAt(result.length() - 1) != ':') result.append(':');
            result.append(Integer.toHexString(groups[index]));
        }
        return result.toString();
    }
}
