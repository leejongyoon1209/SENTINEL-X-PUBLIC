package io.sentinelx.collector.telemetry;

import java.time.Instant;
import java.util.Map;

/** Trusted deployment-installed provider, never loaded from input paths/class names.
 * Implementations must authenticate owner/resource/tenant/range/budget/root authority,
 * current expiry/revocation, isolation and broker read-only ACLs. No built-in issuer.
 */
public interface CaptureAuthority {
    /** One initial decision, before client construction or root writes. */
    Map<String,Object> authorize(FiniteCaptureScope scope);
    /** Requires successful initial authorization; never an authorization fallback. */
    void revalidate(FiniteCaptureScope scope, Instant now);
}
