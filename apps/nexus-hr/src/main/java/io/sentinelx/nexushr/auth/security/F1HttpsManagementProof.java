package io.sentinelx.nexushr.auth.security;

import jakarta.servlet.http.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/** Terminal, volatile, identity-only proof. No downstream services or persistence dependencies. */
public final class F1HttpsManagementProof {
    public static final String VERSION="f1-https-management-proof-v1";
    public static final String PATH="/_f1/https-acceptance";
    private static final String UUID4="[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
    private static final Pattern BODY=Pattern.compile("\\{\\\"version\\\":\\\""+VERSION+"\\\",\\\"attempt_id\\\":\\\"("+UUID4+")\\\",\\\"challenge\\\":\\\"([0-9a-f]{64})\\\"\\}");
    private final String policy, deployment, boot;
    private final Instant opens, expires;
    private final Clock clock;
    private final LongSupplier nanos;
    private final long activated, monotonicLifetime;
    // No eviction inside the one <=10s window. Saturation rejects; a new boot identity invalidates old client expectations after restart.
    private final Set<String> attempts=new HashSet<>(), challenges=new HashSet<>();
    public F1HttpsManagementProof(String policy,String deployment,Instant opens,Instant expires,Clock clock,LongSupplier nanos) {
        F1HttpsClientBoundary.require(policy!=null&&policy.matches("[0-9a-f]{64}")&&deployment!=null&&deployment.matches("[0-9a-f]{64}"));
        F1HttpsClientBoundary.require(opens!=null&&expires!=null&&expires.isAfter(opens)&&!expires.isAfter(opens.plusSeconds(10)));
        this.policy=policy;this.deployment=deployment;this.opens=opens;this.expires=expires;this.clock=Objects.requireNonNull(clock);
        this.nanos=Objects.requireNonNull(nanos);this.activated=nanos.getAsLong();this.boot=UUID.randomUUID().toString();
        Duration untilExpiry=Duration.between(clock.instant(),expires);
        F1HttpsClientBoundary.require(!untilExpiry.isNegative()&&untilExpiry.compareTo(Duration.ofMinutes(5))<=0);
        this.monotonicLifetime=untilExpiry.toNanos();
    }
    public String bootIdentity(){return boot;}
    public static String policyDigest(String issuer,String leaf,Set<String> rules,String deployment,Instant opens,Instant expires) {
        // Versioned deterministic serialization, not a client-supplied self-attestation.
        String text=VERSION+"\n"+issuer+"\n"+leaf+"\n"+String.join(",",new TreeSet<>(rules))+"\n"+deployment+"\n"+opens+"\n"+expires+"\nPOST "+PATH+"\n";
        return F1HttpsClientBoundary.hash(text.getBytes(StandardCharsets.UTF_8));
    }
    private synchronized boolean consume(String attempt,String challenge) {
        if(attempts.size()>=256||attempts.contains(attempt)||challenges.contains(challenge))return false;
        attempts.add(attempt);challenges.add(challenge);return true;
    }
    private boolean valid(long start) {
        Instant now=clock.instant();
        return !now.isBefore(opens)&&now.isBefore(expires)&&nanos.getAsLong()-activated>=0
            &&nanos.getAsLong()-activated<monotonicLifetime&&nanos.getAsLong()-start<5_000_000_000L;
    }
    public void respond(HttpServletRequest request,HttpServletResponse response,String observedLeaf) throws IOException {
        long start=nanos.getAsLong();
        response.setHeader("Connection","close");response.setHeader("Cache-Control","no-store");
        // Strict header allowlist prevents identity forwarding/cookies/correlation, ambiguous framing and upgrade.
        Set<String> allowed=Set.of("host","content-type","content-length","connection");
        boolean headers=true;
        for(String name:Collections.list(request.getHeaderNames())) {
            if(!allowed.contains(name.toLowerCase(Locale.ROOT))||Collections.list(request.getHeaders(name)).size()!=1)headers=false;
        }
        long length=request.getContentLengthLong();
        Object protocol=request.getAttribute(org.apache.tomcat.util.net.SSLSupport.PROTOCOL_VERSION_KEY);
        if(!headers||!valid(start)||!"POST".equals(request.getMethod())||!PATH.equals(request.getRequestURI())
                ||!"application/json".equals(request.getContentType())||length<=0||length>256
                ||!Long.toString(length).equals(request.getHeader("Content-Length"))
                ||!"TLSv1.3".equals(protocol)||!"close".equalsIgnoreCase(request.getHeader("Connection"))
                ||!"nexus-hr:8081".equals(request.getHeader("Host"))) {reject(response);return;}
        byte[] bytes=new byte[(int)length];int count=0;
        try {
            var input=request.getInputStream();
            while(count<bytes.length&&valid(start)) {
                int n=input.read(bytes,count,bytes.length-count);if(n<=0)break;count+=n;
            }
        } catch(IOException rejected) {reject(response);return;}
        var match=BODY.matcher(new String(bytes,StandardCharsets.US_ASCII));
        if(count!=bytes.length||!valid(start)||!match.matches()||!consume(match.group(1),match.group(2))) {reject(response);return;}
        String body="{\"version\":\""+VERSION+"\",\"attempt_id\":\""+match.group(1)+"\",\"challenge\":\""+match.group(2)
            +"\",\"client_leaf_der_sha256\":\""+observedLeaf+"\",\"policy_sha256\":\""+policy
            +"\",\"deployment_binding_sha256\":\""+deployment+"\",\"server_boot_id\":\""+boot
            +"\",\"tls_protocol\":\"TLSv1.3\",\"result\":\"SERVER_CLIENT_IDENTITY_ACCEPTED\"}";
        byte[] output=body.getBytes(StandardCharsets.US_ASCII);
        if(output.length>2048||!valid(start)){reject(response);return;}
        response.setStatus(200);response.setContentType("application/json");response.setContentLength(output.length);
        response.getOutputStream().write(output);
    }
    private static void reject(HttpServletResponse response){response.setStatus(403);response.setContentLength(0);}
}
