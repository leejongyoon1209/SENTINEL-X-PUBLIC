package io.sentinelx.nexushr.auth.security;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.cert.*;
import java.time.Clock;
import java.util.*;
import javax.security.auth.x500.X500Principal;

/** HTTPS caller authorization ONLY: no JWT, D1, fixture, capture or workload authority. */
public final class F1HttpsClientBoundary implements Filter {
    public static final String VERSION = "f1-https-client-access-v1";
    public static final String CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
    public static final X500Principal CLIENT = new X500Principal("CN=sentinel-f1-https-client");
    public static final X500Principal ISSUER = new X500Principal("CN=Sentinel F1 HTTPS Client CA");
    private final X509Certificate issuer;
    private final String leafPin;
    private final Set<String> rules;
    private final Clock clock;
    private final Runnable revalidate;
    private final F1HttpsManagementProof proof;

    public F1HttpsClientBoundary(X509Certificate issuer, String leafPin, Set<String> rules,
            Clock clock, Runnable revalidate) {
        this(issuer,leafPin,rules,clock,revalidate,null);
    }
    public F1HttpsClientBoundary(X509Certificate issuer,String leafPin,Set<String> rules,
            Clock clock,Runnable revalidate,F1HttpsManagementProof proof) {
        require(issuer != null && leafPin != null && leafPin.matches("[0-9a-f]{64}"));
        require(rules != null && rules.size() <= 8 && clock != null && revalidate != null);
        for (String rule : rules) require(rule != null && rule.matches("(GET|POST) /[A-Za-z0-9_/-]{1,120}")
                && !rule.contains("//") && !rule.contains(".."));
        try {
            require(issuer.getSubjectX500Principal().equals(ISSUER) && issuer.getBasicConstraints() >= 0);
            require(issuer.getIssuerX500Principal().equals(ISSUER));
            require(issuer.getKeyUsage() != null && issuer.getKeyUsage().length > 5 && issuer.getKeyUsage()[5]);
            issuer.checkValidity(Date.from(clock.instant()));
            issuer.verify(issuer.getPublicKey()); // Dedicated self-signed HTTPS issuer, not a Fresh/Kafka intermediate.
        } catch (java.security.GeneralSecurityException failure) { throw new IllegalArgumentException("F1_HTTPS_CONFIG_REJECTED"); }
        this.issuer=issuer; this.leafPin=leafPin; this.rules=Set.copyOf(rules); this.clock=clock; this.revalidate=revalidate;this.proof=proof;
    }

    public static String hash(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }
    public static byte[] pinned(Path path, String pin) {
        require(path != null && path.isAbsolute() && path.normalize().equals(path)
                && pin != null && pin.matches("[0-9a-f]{64}"));
        for (Path p=path; p!=null; p=p.getParent()) require(!Files.isSymbolicLink(p));
        try {
            require(Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS) && Files.size(path) <= 32768);
            byte[] bytes=Files.readAllBytes(path); require(hash(bytes).equals(pin)); return bytes;
        } catch (IOException failure) { throw new IllegalArgumentException("F1_HTTPS_CONFIG_REJECTED"); }
    }
    public static void require(boolean value) {
        if (!value) throw new IllegalArgumentException("F1_HTTPS_CONFIG_REJECTED");
    }
    @Override public void doFilter(ServletRequest raw, ServletResponse output, FilterChain chain)
            throws IOException, ServletException {
        if (!(raw instanceof HttpServletRequest request) || !(output instanceof HttpServletResponse response))
            throw new ServletException("F1_HTTPS_REQUEST_REJECTED");
        boolean management=request.getRequestURI().startsWith("/_f1/");
        if(management&&(proof==null||!F1HttpsManagementProof.PATH.equals(request.getRequestURI())||!"POST".equals(request.getMethod()))) {
            response.setStatus(403);response.setContentLength(0);return;
        }
        boolean permitted=false;
        String observedLeaf=null;
        try {
            revalidate.run();
            Object supplied=request.getAttribute("jakarta.servlet.request.X509Certificate");
            Object cipher=request.getAttribute("jakarta.servlet.request.cipher_suite");
            if (request.isSecure() && "https".equals(request.getScheme())
                    && !response.isCommitted()
                    && (request.getAuthType()==null || "CLIENT_CERT".equals(request.getAuthType()))
                    && request.getDispatcherType()==DispatcherType.REQUEST && !request.isAsyncStarted()
                    && cipher instanceof String suite && !suite.isBlank()
                    && supplied instanceof X509Certificate[] certificates
                    && certificates.length >= 1 && certificates.length <= 2
                    && certificates[0] != null && request.getQueryString()==null
                    && request.getContextPath().isEmpty()) {
                X509Certificate leaf=certificates[0];
                leaf.checkValidity(Date.from(clock.instant()));
                issuer.checkValidity(Date.from(clock.instant()));
                boolean[] usage=leaf.getKeyUsage();
                if (hash(leaf.getEncoded()).equals(leafPin) && leaf.getBasicConstraints()<0
                        && CLIENT.equals(leaf.getSubjectX500Principal())
                        && issuer.getSubjectX500Principal().equals(leaf.getIssuerX500Principal())
                        && usage!=null && usage.length>0 && usage[0]
                        && leaf.getExtendedKeyUsage()!=null && leaf.getExtendedKeyUsage().equals(List.of(CLIENT_AUTH))
                        && (certificates.length==1 || certificates[1]!=null
                            && Arrays.equals(certificates[1].getEncoded(),issuer.getEncoded()))
                        && (management || rules.contains(request.getMethod()+" "+request.getRequestURI()))) {
                    leaf.verify(issuer.getPublicKey()); observedLeaf=hash(leaf.getEncoded());permitted=true;
                }
            }
        } catch (java.security.GeneralSecurityException | RuntimeException rejected) {
            // No path, certificate, request header or parser data in response/logs.
            permitted=false;
        }
        if (!permitted) {
            if (!response.isCommitted()) { response.setStatus(403); response.setContentLength(0); }
            return; // Never sendError: do not dispatch an error through canonical ingress.
        }
        if(management){proof.respond(request,response,observedLeaf);return;}
        chain.doFilter(request,response); // Existing JWT and D1 checks remain downstream.
    }
}
