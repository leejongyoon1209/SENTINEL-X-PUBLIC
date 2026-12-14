package io.sentinelx.collector.telemetry;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Map;
import tools.jackson.databind.ObjectMapper;

/** Single-use local capability. No bean, operating grant, lease or runtime mode.
 * Supported only in a caller-controlled fresh NTFS workspace. Locks and file
 * keys do not defeat privileged parent swaps/ABA or establish external custody.
 */
public final class ResearchCollectorRoot implements AutoCloseable {
    static final String MARKER = ".c1-offline-workspace.json";
    static final String ROOT_MARKER = ".c1-dedicated-root.json";
    private final Path workspace;
    private final Path root;
    private final Object workspaceKey;
    private final Object rootKey;
    private final CollectionRunSpec spec;
    private final CollectorDeliveryLedger.Scope scope;
    private final String fixtureSha256;
    private final FileChannel owner;
    private final FileLock lock;
    private final Path claim;
    private final FileChannel workspacePin;
    private final FileChannel rootPin;
    private boolean consumed;
    private boolean closed;

    private ResearchCollectorRoot(Path workspace, Path root, CollectionRunSpec spec,
            CollectorDeliveryLedger.Scope scope, String fixture, FileChannel owner, FileLock lock) throws IOException {
        this.workspace=workspace; this.root=root; this.spec=spec; this.scope=scope;
        fixtureSha256=fixture; this.owner=owner; this.lock=lock;
        workspaceKey=identity(workspace); rootKey=identity(root);
        claim=workspace.resolve("claims").resolve(spec.runId().toString());
        rootPin=FileChannel.open(root.resolve(ROOT_MARKER),StandardOpenOption.READ,
                com.sun.nio.file.ExtendedOpenOption.NOSHARE_DELETE,com.sun.nio.file.ExtendedOpenOption.NOSHARE_WRITE);
        try {
            workspacePin=FileChannel.open(workspace.resolve(MARKER),StandardOpenOption.READ,
                    com.sun.nio.file.ExtendedOpenOption.NOSHARE_DELETE,com.sun.nio.file.ExtendedOpenOption.NOSHARE_WRITE);
        } catch(IOException|RuntimeException error) {rootPin.close();throw error;}
    }

    /** Provisioning creates ONLY a fresh synthetic workspace, not a production root. */
    static void provisionOffline(Path workspace, ObjectMapper mapper) throws IOException {
        provision(workspace,CanonicalJson.bytes(mapper.valueToTree(Map.of(
                "origin","SYNTHETIC","operational_authorization",false))));
    }

    /** Separate capture marker is a local binding, never an operational grant. */
    static void provisionCapture(Path workspace, String scopeHash) throws IOException {
        provision(workspace,captureMarker(scopeHash));
    }
    private static byte[] captureMarker(String scopeHash) {
        if(scopeHash==null || !scopeHash.matches("[0-9a-f]{64}")) fail("CAPTURE_SCOPE_BINDING");
        return CanonicalJson.bytes(new ObjectMapper().valueToTree(Map.of(
                "mode","FINITE_NONCOMMITTING","scope_sha256",scopeHash,"operational_authorization",false)));
    }
    private static void provision(Path workspace, byte[] marker) throws IOException {
        safeAncestors(workspace.getParent());
        if (!workspace.isAbsolute() || !workspace.normalize().equals(workspace)) fail("C1_UNSAFE_ROOT");
        if (!Files.getFileStore(workspace.getParent()).type().equalsIgnoreCase("NTFS")) fail("C1_FILESYSTEM_UNSUPPORTED");
        Files.createDirectory(workspace);
        writeNew(workspace.resolve(MARKER), marker);
        Files.createDirectory(workspace.resolve("claims"));
        Files.createDirectory(workspace.resolve("roots"));
    }

    static ResearchCollectorRoot claimOffline(Path workspace, CollectionRunSpec spec,
            CollectorDeliveryLedger.Scope scope, String fixtureSha256) throws IOException {
        return claim(workspace,spec,scope,fixtureSha256,CanonicalJson.bytes(new ObjectMapper().valueToTree(
                Map.of("origin","SYNTHETIC","operational_authorization",false))),"SYNTHETIC");
    }
    static ResearchCollectorRoot claimCapture(Path workspace, CollectionRunSpec spec,
            CollectorDeliveryLedger.Scope scope, String fixtureSha256, String origin) throws IOException {
        if(!origin.equals("SYNTHETIC") && !origin.equals("OBSERVED_SYSTEM_TELEMETRY")) fail("CAPTURE_ORIGIN");
        return claim(workspace,spec,scope,fixtureSha256,captureMarker(scope.scopeSha256()),origin);
    }
    private static ResearchCollectorRoot claim(Path workspace, CollectionRunSpec spec,
            CollectorDeliveryLedger.Scope scope, String fixtureSha256, byte[] expected, String origin) throws IOException {
        safeAncestors(workspace);
        if (!Files.isRegularFile(workspace.resolve(MARKER),LinkOption.NOFOLLOW_LINKS)
                || !spec.runId().equals(scope.runId()) || !spec.schemaBundleSha256().equals(scope.schemaSha256())
                || fixtureSha256==null || !fixtureSha256.matches("[0-9a-f]{64}")) fail("C1_BINDING_OR_WORKSPACE");
        byte[] marker=Files.readAllBytes(workspace.resolve(MARKER));
        if(!java.util.Arrays.equals(marker,expected)) fail("C1_WORKSPACE_MARKER");
        safeAncestors(workspace.resolve("claims")); safeAncestors(workspace.resolve("roots"));
        Path claim=workspace.resolve("claims").resolve(spec.runId().toString());
        Files.createDirectory(claim); // permanent atomic reservation, including interruption
        FileChannel channel=FileChannel.open(claim.resolve("owner.lock"),StandardOpenOption.CREATE_NEW,
                StandardOpenOption.READ,StandardOpenOption.WRITE);
        try {
            FileLock lock=channel.tryLock();
            if(lock==null) fail("C1_OWNER_UNAVAILABLE");
            Path root=workspace.resolve("roots").resolve(spec.runId().toString());
            Files.createDirectory(root); // existing/failed/retired/empty => never adopt
            writeNew(root.resolve(ROOT_MARKER),CanonicalJson.bytes(new ObjectMapper().valueToTree(Map.of(
                    "origin",origin,"run_id",spec.runId().toString(),"scope_sha256",scope.scopeSha256(),
                    "tenant_id",scope.tenantId().toString(),"fixture_sha256",fixtureSha256))));
            // Distinct-path isSameFile performs the native identity comparison
            // even when this Windows provider exposes no Basic fileKey.
            Files.createLink(claim.resolve("root-witness"),root.resolve(ROOT_MARKER));
            Files.createLink(claim.resolve("workspace-witness"),workspace.resolve(MARKER));
            return new ResearchCollectorRoot(workspace,root,spec,scope,fixtureSha256,channel,lock);
        } catch(IOException|RuntimeException error) { channel.close(); throw error; }
    }

    synchronized Path consume(CollectionRunSpec expected) throws IOException {
        if(consumed || !spec.equals(expected)) fail("C1_CAPABILITY_REPLAY_OR_BINDING");
        requireOwned(); consumed=true;
        try(var entries=Files.list(root)) {
            if(entries.anyMatch(path->!path.getFileName().toString().equals(ROOT_MARKER))) fail("C1_ROOT_NOT_FRESH");
        }
        return root;
    }
    synchronized void requireOwned() throws IOException {
        if(closed || !lock.isValid() || !owner.isOpen() || !rootPin.isOpen() || !workspacePin.isOpen()) fail("C1_OWNERSHIP_LOST");
        safeAncestors(root);
        if((workspaceKey!=null && !workspaceKey.equals(identity(workspace)))
                || (rootKey!=null && !rootKey.equals(identity(root)))
                || !Files.isSameFile(workspace.resolve(MARKER),claim.resolve("workspace-witness"))
                || !Files.isSameFile(root.resolve(ROOT_MARKER),claim.resolve("root-witness"))) fail("C1_ROOT_IDENTITY_CHANGED");
    }
    CollectorDeliveryLedger.Scope scope() { return scope; }
    String fixtureSha256() { return fixtureSha256; }
    Path path() { return root; }

    static void rejectUnguarded(Path candidate) throws IOException {
        for(Path p=candidate.toAbsolutePath().normalize();p!=null;p=p.getParent()) {
            rejectMarkedAncestors(p);
            if(Files.exists(p,LinkOption.NOFOLLOW_LINKS)) rejectMarkedAncestors(p.toRealPath());
        }
    }
    private static void rejectMarkedAncestors(Path candidate) {
        for(Path p=candidate;p!=null;p=p.getParent())
            if(Files.exists(p.resolve(MARKER),LinkOption.NOFOLLOW_LINKS)
                    || Files.exists(p.resolve(ROOT_MARKER),LinkOption.NOFOLLOW_LINKS)) fail("C1_GUARDED_CAPABILITY_REQUIRED");
    }
    static void safeAncestors(Path path) throws IOException {
        if(path==null || !path.isAbsolute() || !path.normalize().equals(path)
                || path.toString().startsWith("\\\\")) fail("C1_UNSAFE_ROOT");
        for(Path p=path;p!=null;p=p.getParent()) identity(p);
    }
    private static Object identity(Path path) throws IOException {
        BasicFileAttributes attributes=Files.readAttributes(path,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!attributes.isDirectory() || attributes.isOther() || attributes.isSymbolicLink())
            fail("C1_UNSAFE_ROOT");
        if(!path.toRealPath().equals(path.toAbsolutePath().normalize())) fail("C1_UNSAFE_ROOT");
        return attributes.fileKey();
    }
    static void writeNew(Path path, byte[] bytes) throws IOException {
        try(FileChannel channel=FileChannel.open(path,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)) {
            ByteBuffer buffer=ByteBuffer.wrap(bytes);while(buffer.hasRemaining())channel.write(buffer);channel.force(true);
        }
    }
    static void fail(String code) { throw new CollectionIntegrityException(code); }
    @Override public synchronized void close() throws IOException {
        closed=true;
        try { if(lock.isValid())lock.release(); }
        finally {try {rootPin.close();} finally {try {workspacePin.close();} finally {owner.close();}}}
    }
}
