package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import tools.jackson.databind.ObjectMapper;

/** Explicit owner composition only; no bean, endpoint, issuer, key or capture privilege.
 * The separately pinned owner policy is the local trust anchor. A header selects
 * a previously signed binding; it cannot supply a run, account, epoch or scope.
 */
public final class OwnerD1RuntimeProvider implements AutoCloseable {
    public static final String VERSION="f1-owner-source-enrollment-v1";
    public static final String PURPOSE="SOURCE_ENROLLMENT_ONLY";
    public record Envelope(String payloadBase64,String signatureBase64) {}
    public record Policy(String version,String owner,String operator,String publicKeyBase64,
            String grantPath,String grantSha256,String root,String stopMarker,int journalLimit,int maxSourceSeconds) {
        @Override public String toString() { return "Policy[RESTRICTED]"; }
    }
    public record Grant(String version,String purpose,String owner,String operator,String grantId,
            String issuedAt,String expiresAt,String root,String qualificationSha256,
            ProducerEvidence.Scope scope,List<D1Admission.Binding> bindings) {
        @Override public String toString() { return "Grant[RESTRICTED]"; }
    }
    private final Policy policy;
    private final Grant grant;
    private final Path policyPath;
    private final String policyPin;
    private final Clock clock;
    private final Map<String,D1Admission.Binding> bindings;
    private final Set<String> consumed=ConcurrentHashMap.newKeySet();
    private Instant localPilotStart;
    private final List<RequestTelemetryContext> localPilotAdmitted=new java.util.ArrayList<>(2);
    private boolean localPilotDraining;
    private boolean f2LocalPair;
    private int localPilotExpected=2;
    private final ProducerEvidence producer;
    private final IngressEvidence ingress;
    private final java.util.concurrent.atomic.AtomicBoolean closed=new java.util.concurrent.atomic.AtomicBoolean();

    public OwnerD1RuntimeProvider(Path policyPath,String policyPin,Clock clock) throws IOException {
        this.policyPath=policyPath;this.policyPin=policyPin;this.clock=clock;
        try {
        var mapper=new ObjectMapper();
        byte[] policyBytes=read(policyPath,65536);
        require(hash(policyBytes).equals(policyPin),"D1_OWNER_POLICY_PIN");
        policy=mapper.readValue(policyBytes,Policy.class);
        require(VERSION.equals(policy.version())&&policy.owner()!=null&&!policy.owner().isBlank()
                &&System.getProperty("user.name").equals(policy.operator())
                &&policy.journalLimit()>0&&policy.journalLimit()<=4096
                &&policy.maxSourceSeconds()>0&&policy.maxSourceSeconds()<=3600,"D1_OWNER_POLICY");
        byte[] envelopeBytes=read(Path.of(policy.grantPath()),65536);
        require(hash(envelopeBytes).equals(policy.grantSha256()),"D1_OWNER_GRANT_PIN");
        var envelope=mapper.readValue(envelopeBytes,Envelope.class);
        byte[] payload=Base64.getDecoder().decode(envelope.payloadBase64());
        require(payload.length>0&&payload.length<=49152,"D1_OWNER_GRANT_LIMIT");
        try {
            var verifier=Signature.getInstance("Ed25519");
            verifier.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(
                    new X509EncodedKeySpec(Base64.getDecoder().decode(policy.publicKeyBase64()))));
            verifier.update(payload);
            require(verifier.verify(Base64.getDecoder().decode(envelope.signatureBase64())),"D1_OWNER_SIGNATURE");
        } catch(java.security.GeneralSecurityException error) {
            throw new IllegalArgumentException("D1_OWNER_SIGNATURE",error);
        }
        grant=mapper.readValue(payload,Grant.class);
        require(VERSION.equals(grant.version())&&PURPOSE.equals(grant.purpose())
                &&policy.owner().equals(grant.owner())&&policy.operator().equals(grant.operator())
                &&grant.grantId()!=null&&grant.grantId().matches("[A-Za-z0-9._-]{1,64}")
                &&policy.root().equals(grant.root())
                &&grant.qualificationSha256()!=null&&grant.qualificationSha256().matches("[0-9a-f]{64}")
                &&grant.scope()!=null&&grant.bindings()!=null&&!grant.bindings().isEmpty()
                &&grant.bindings().size()<=4096,"D1_OWNER_PURPOSE_OR_SCOPE");
        checkFilesAndTime(); // Report expired authority before inspecting per-attempt claims.
        var selected=new java.util.HashMap<String,D1Admission.Binding>();
        var attempts=new java.util.HashSet<java.util.UUID>();
        var transports=new java.util.HashSet<java.util.UUID>();
        var indices=new java.util.HashSet<Integer>();
        for(var binding:grant.bindings()) {
            D1Admission.requireScope(grant.scope(),binding.scope());
            require(!binding.expires().isAfter(Instant.parse(grant.expiresAt()))
                    &&binding.expires().isAfter(clock.instant())
                    &&grant.scope().accounts().contains(binding.account().value())
                    &&selected.putIfAbsent(binding.token(),binding)==null
                    &&attempts.add(binding.attempt())&&transports.add(binding.transport())
                    &&indices.add(binding.index()),"D1_OWNER_DUPLICATE_OR_BINDING");
            for(var identity:List.of(binding.source(),binding.account()))
                require(new ProducerEvidence.Epoch(identity.keyVersion(),identity.keyEpoch())
                    .equals(grant.scope().epochs().get(identity.domain().name())),"D1_OWNER_EPOCH");
        }
        bindings=Map.copyOf(selected);
        require(java.util.stream.IntStream.range(0,bindings.size()).allMatch(indices::contains),"D1_OWNER_ATTEMPT_INVENTORY");
        require(!Files.exists(Path.of(policy.stopMarker()),LinkOption.NOFOLLOW_LINKS),"D1_OWNER_STOPPED");
        checkFilesAndTime(); // No root or journal before all authority checks.
        Path root=Path.of(policy.root());safeParents(root.getParent());
        require(root.isAbsolute()&&root.normalize().equals(root),"D1_OWNER_UNSAFE_PATH");
        Files.createDirectory(root); // Permanent single-use reservation; partial failure is not reusable.
        producer=new ProducerEvidence(grant.scope(),new ProducerEvidenceJournal(root.resolve("producer"),policy.journalLimit()),clock,()-> {
            try {revalidate();} catch(IOException failure) {throw new IllegalStateException("D1_SOURCE_UNAVAILABLE",failure);}
        });
        ingress=new IngressEvidence(grant.scope(),new ProducerEvidenceJournal(root.resolve("ingress"),policy.journalLimit()),clock);
        } catch(java.nio.file.FileAlreadyExistsException failure) {
            throw new IllegalArgumentException("D1_OWNER_ROOT_REUSE");
        } catch(IOException failure) {
            // Do not expose private paths or parser fragments in Spring startup logs.
            throw new IOException("D1_OWNER_IO_REJECTED");
        } catch(RuntimeException failure) {
            String code=failure.getMessage();
            throw new IllegalArgumentException(code!=null&&code.matches("D1_[A-Z_]{1,64}")
                    ?code:"D1_OWNER_INPUT_REJECTED");
        }
    }

    public ProducerEvidence producer() { return producer; }
    public IngressEvidence ingress() { return ingress; }
    public ProducerEvidence.Scope scope() { return grant.scope(); }
    Path root() {return Path.of(policy.root());}
    int journalLimit() {return policy.journalLimit();}

    /** R2 only. The existing pinned grant must already cover the two accounts and drain window. */
    public synchronized void configureLocalPilot(Instant start) {
        Instant end=start.plusSeconds(260);
        require(localPilotStart==null&&clock.instant().isBefore(start.minusSeconds(1))
                &&!start.isBefore(scope().start())&&end.isBefore(Instant.parse(grant.expiresAt()))
                &&bindings.size()==2&&scope().accounts().size()==2
                &&bindings.values().stream().map(b->b.account().value()).distinct().count()==2
                &&bindings.values().stream().allMatch(b->!b.expires().isBefore(start.plusSeconds(60))),
                "D1_R2_PILOT_SCOPE");
        localPilotStart=start;
    }

    /** Opt-in, synthetic-only F2 pair; the ordinary two-login pilot remains unchanged. */
    public synchronized void configureF2LocalPair(Instant start) {
        Instant end=start.plusSeconds(260);
        int[] deadlines={16,26,33,40,47,76,83,90,97,110};
        require(localPilotStart==null&&clock.instant().isBefore(start.minusSeconds(1))
                &&!start.isBefore(scope().start())&&end.isBefore(Instant.parse(grant.expiresAt()))
                &&"5ecedbe3aa9bf12aeed95413cf5269ef97772ba955fef02de73eabbf571ef8da".equals(grant.qualificationSha256())
                &&"SYNTHETIC F2 PAIR TEST OWNER".equals(grant.owner())
                &&("f2-synthetic-"+scope().runId()).equals(grant.grantId())
                &&bindings.size()==10
                &&bindings.values().stream().map(b->b.account().value()).distinct().count()==1,
                "D1_F2_PAIR_SCOPE");
        var byIndex=new java.util.HashMap<Integer,D1Admission.Binding>();
        for(var binding:bindings.values())byIndex.put(binding.index(),binding);
        for(int index=0;index<deadlines.length;index++) {
            var binding=byIndex.get(index);
            require(binding!=null&&binding.expires().equals(start.plusSeconds(deadlines[index])),
                    "D1_F2_PAIR_SCHEDULE");
        }
        f2LocalPair=true;
        localPilotExpected=10;
        localPilotStart=start;
    }

    public synchronized void beginLocalPilotDrain() throws IOException {
        revalidate();
        require(localPilotStart!=null&&!localPilotDraining&&!clock.instant().isBefore(localPilotStart.plusSeconds(240)),
                "D1_R2_PILOT_DRAIN");
        localPilotDraining=true;
        require(localPilotAdmitted.size()==localPilotExpected,"D1_R2_PILOT_ATTEMPTS");
    }

    public synchronized boolean localPilotIngressComplete() {
        return localPilotDraining&&localPilotAdmitted.size()==localPilotExpected
                &&localPilotAdmitted.stream().allMatch(ingress::completedForLocalPilot);
    }

    /** Existing D1 performs the actual route, token, source/account/epoch and receipt checks. */
    public synchronized void admit(HttpServletRequest request,RequestTelemetryContext context) {
        var tokens=request.getHeaders("X-Sentinel-Correlation");
        if(tokens==null||!tokens.hasMoreElements())return; // Ordinary requests retain normal behavior.
        String selector=tokens.nextElement();
        try {
            revalidate();
            var binding=bindings.get(selector);
            require(!tokens.hasMoreElements(),"D1_CORRELATION_CONFLICT");
            require(binding!=null,"D1_MISSING_AUTHORIZED_CONTEXT");
            if(localPilotStart!=null) {
                Instant now=clock.instant();
                require(!localPilotDraining&&!now.isBefore(localPilotStart)
                        &&now.isBefore(localPilotStart.plusSeconds(f2LocalPair?120:60)),
                        "D1_R2_PILOT_WINDOW");
                require(f2LocalPair
                        ? D1Admission.f2RouteAllowed(binding.index(),request.getMethod(),
                            request.getRequestURI(),request.getQueryString())
                        : "POST".equals(request.getMethod())
                            &&"/api/v1/auth/login".equals(request.getRequestURI())
                            &&request.getQueryString()==null,"D1_UNSUPPORTED_SOURCE");
            }
            require(consumed.add(selector),"D1_REPLAY_OR_COLLISION");
            new D1Admission(ingress,producer,binding,clock,f2LocalPair).admit(request,context);
            if(localPilotStart!=null&&context.d1Selected()&&!context.researchQuarantined()
                    &&!context.snapshot().unavailable().containsKey("d1_admission"))localPilotAdmitted.add(context);
        } catch(IOException|RuntimeException error) {
            context.selectD1Admission();
            producer.rejectAdmission(context);
            D1Admission.unavailable(context,error instanceof RuntimeException runtime?D1Admission.reason(runtime):"D1_SOURCE_UNAVAILABLE");
        }
    }

    /** Must also be called at controlled source/publication boundaries, not just servlet entry. */
    public void revalidate() throws IOException {
        require(!closed.get(),"D1_OWNER_STOPPED");
        try { checkFilesAndTime(); }
        catch(IOException|RuntimeException failure) { close();throw failure; }
    }
    private void checkFilesAndTime() throws IOException {
        Instant now=clock.instant(),issued=Instant.parse(grant.issuedAt()),expires=Instant.parse(grant.expiresAt());
        require(!issued.isAfter(now)&&now.isBefore(expires)&&issued.isBefore(expires)
                &&!issued.isBefore(grant.scope().start())&&!expires.isAfter(grant.scope().end())
                &&java.time.Duration.between(grant.scope().start(),grant.scope().end()).getSeconds()
                    <=policy.maxSourceSeconds(),"D1_OWNER_EXPIRED");
        safeParents(Path.of(policy.stopMarker()).getParent());
        require(!Files.exists(Path.of(policy.stopMarker()),LinkOption.NOFOLLOW_LINKS),"D1_OWNER_STOPPED");
        require(hash(read(policyPath,65536)).equals(policyPin)
                &&hash(read(Path.of(policy.grantPath()),65536)).equals(policy.grantSha256()),"D1_OWNER_INPUT_CHANGED");
    }
    @Override public void close() {
        if(!closed.compareAndSet(false,true))return;
        if(ingress!=null)ingress.closeFence();
        if(producer!=null)producer.fence();
    }
    public Map<String,Object> status() {
        try {revalidate();} catch(IOException|RuntimeException unavailable) {close();}
        var result=new java.util.TreeMap<String,Object>();
        result.put("provider",VERSION);result.put("collectionRunId",grant.scope().runId().toString());
        result.put("scopeSha256",grant.scope().scopeSha256());result.put("expiresAt",grant.expiresAt());
        result.put("closed",closed.get());result.put("drained",producer.drained());
        result.put("activeOperations",producer.activeOperations());
        result.put("consumedAttempts",consumed.size());result.put("expectedAttempts",bindings.size());
        result.put("captureAuthority",false);result.put("fixtureAuthority",false);result.put("policySha256",policyPin);
        return Map.copyOf(result);
    }
    private static void require(boolean condition,String code) {
        if(!condition)throw new IllegalArgumentException(code);
    }
    private static String hash(byte[] data) {
        try {return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));}
        catch(java.security.NoSuchAlgorithmException impossible) {throw new IllegalStateException(impossible);}
    }
    private static void safeParents(Path path) throws IOException {
        require(path!=null&&path.isAbsolute()&&path.normalize().equals(path)
                &&!path.toString().startsWith("\\\\"),"D1_OWNER_UNSAFE_PATH");
        for(Path p=path;p!=null;p=p.getParent()) {
            var a=Files.readAttributes(p,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            require(a.isDirectory()&&!a.isOther()&&!a.isSymbolicLink()
                    &&p.toRealPath().equals(p),"D1_OWNER_UNSAFE_PATH");
        }
    }
    private static byte[] read(Path path,int limit) throws IOException {
        safeParents(path.getParent());
        var a=Files.readAttributes(path,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        require(a.isRegularFile()&&!a.isOther()&&!a.isSymbolicLink()&&a.size()<=limit,"D1_OWNER_UNSAFE_FILE");
        try(var input=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes=input.readNBytes(limit+1);
            require(bytes.length<=limit,"D1_OWNER_UNSAFE_FILE");return bytes;
        }
    }
}
