package io.sentinelx.collector.telemetry;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicBoolean;
import tools.jackson.databind.ObjectMapper;

/** Separate entrypoint, never a Spring bean or default service startup mode. */
public final class FiniteCaptureMain {
    private FiniteCaptureMain() {}
    public static void main(String[] args) {
        int code=2;
        try {
            if(args.length!=2 || !args[0].equals("--scope"))FiniteCaptureDriver.fail("CAPTURE_ARGUMENTS");
            var providers=ServiceLoader.load(CaptureAuthority.class).stream().toList();
            if(providers.size()!=1)FiniteCaptureDriver.fail("CAPTURE_AUTHORITY_UNAVAILABLE");
            var path=Path.of(args[1]);ResearchCollectorRoot.safeAncestors(path.getParent());
            if(!Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS) || Files.size(path)>65536)
                FiniteCaptureDriver.fail("CAPTURE_SCOPE_FILE");
            var scope=FiniteCaptureScope.mapper().readValue(Files.readAllBytes(path),FiniteCaptureScope.class);
            var cancelled=new AtomicBoolean();Thread thread=Thread.currentThread();
            Thread hook=new Thread(()->{cancelled.set(true);thread.interrupt();},"capture-cancel");
            Runtime.getRuntime().addShutdownHook(hook);
            try {
                var result=new FiniteCaptureDriver().capture(scope,providers.get(0).get(),cancelled);
                System.out.println(result.classification());code=0;
            } finally {Runtime.getRuntime().removeShutdownHook(hook);}
        } catch(Exception error) {
            // Never print argv, broker credentials, source payloads or arbitrary exception messages.
            System.err.println("CAPTURE_REJECTED_OR_INCOMPLETE");
        }
        System.exit(code);
    }
}
