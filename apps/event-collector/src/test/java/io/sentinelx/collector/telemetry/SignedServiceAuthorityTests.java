package io.sentinelx.collector.telemetry;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Actual existing Ed25519 provider, public historical test vector, no broker or issuer. */
class SignedServiceAuthorityTests {
    @TempDir Path temp;
    @Test void signedServiceAndTenantScopesCannotSubstituteOrReplay() throws Exception {
        LocalOwnerCaptureAuthorityTests.serviceSignatures(temp.resolve("service"));
    }
    @Test void existingTenantSignaturesStayCompatible() throws Exception {
        var services=temp.resolve("META-INF/services");java.nio.file.Files.createDirectories(services);
        java.nio.file.Files.writeString(services.resolve(CaptureAuthority.class.getName()),LocalOwnerCaptureAuthority.class.getName()+"\n");
        var log=temp.resolve("legacy-provider.log");
        var arguments=temp.resolve("provider.args");
        java.nio.file.Files.writeString(arguments,"-cp\n\""+(System.getProperty("java.class.path")+java.io.File.pathSeparator+temp).replace('\\','/')
                +"\"\n"+LocalOwnerCaptureAuthorityTests.class.getName()+"\n\""+temp.resolve("tenant").toString().replace('\\','/')+"\"\n");
        var child=new ProcessBuilder(Path.of(System.getProperty("java.home"),"bin/java.exe").toString(),"@"+arguments)
                .redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            org.assertj.core.api.Assertions.assertThat(child.waitFor(30,java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            org.assertj.core.api.Assertions.assertThat(child.exitValue()).withFailMessage(java.nio.file.Files.readString(log)).isZero();
        } finally {if(child.isAlive()){child.destroyForcibly();child.waitFor(5,java.util.concurrent.TimeUnit.SECONDS);}}
    }
    @Test void existingSignedDriverExpiryRevocationAndRootGuardsStayCompatible() throws Exception {
        LocalOwnerCaptureAuthorityTests.main(new String[]{temp.resolve("driver").toString(),"--driver-integration"});
    }
}
