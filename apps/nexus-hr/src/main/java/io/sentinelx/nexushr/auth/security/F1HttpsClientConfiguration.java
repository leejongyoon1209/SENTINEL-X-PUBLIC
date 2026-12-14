package io.sentinelx.nexushr.auth.security;

import io.sentinelx.nexushr.auth.telemetry.v2.http.HttpTelemetryFilter;
import jakarta.servlet.*;
import java.io.ByteArrayInputStream;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.*;
import java.time.Clock;
import java.util.*;
import org.springframework.beans.factory.*;
import org.springframework.boot.web.servlet.*;
import org.springframework.context.annotation.*;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;

/** Default-OFF. Malformed enable flag or enabled policy fails application startup. */
@Configuration(proxyBeanMethods=false)
public class F1HttpsClientConfiguration {
    @Bean
    FilterRegistrationBean<Filter> f1HttpsClientRegistration(Environment env) throws CertificateException {
        String enabled=env.getProperty("sentinel.f1.https.enabled","false");
        F1HttpsClientBoundary.require(Set.of("true","false").contains(enabled));
        String proofEnabled=env.getProperty("sentinel.f1.https.proof.enabled","false");
        F1HttpsClientBoundary.require(Set.of("true","false").contains(proofEnabled)
                &&(!proofEnabled.equals("true")||enabled.equals("true")));
        var registration=new FilterRegistrationBean<Filter>();
        registration.setName("f1HttpsClientBoundary"); registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        registration.setMatchAfter(false); registration.setDispatcherTypes(EnumSet.allOf(jakarta.servlet.DispatcherType.class));
        if (enabled.equals("false")) {
            registration.setFilter((request,response,chain)->chain.doFilter(request,response));
            registration.setEnabled(false); return registration;
        }
        F1HttpsClientBoundary.require("sentinel-f1-smoke-20261028-a".equals(env.getProperty("sentinel.f1.https.project"))
                && "true".equals(env.getProperty("server.ssl.enabled"))
                && "need".equals(env.getProperty("server.ssl.client-auth")));
        String path=env.getRequiredProperty("sentinel.f1.https.issuer-certificate");
        String pin=env.getRequiredProperty("sentinel.f1.https.issuer-sha256");
        byte[] bytes=F1HttpsClientBoundary.pinned(Path.of(path),pin);
        X509Certificate issuer=(X509Certificate)CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(bytes));
        F1HttpsClientBoundary.require("PKCS12".equals(env.getRequiredProperty("server.ssl.trust-store-type")));
        String trustLocation=env.getRequiredProperty("server.ssl.trust-store");
        F1HttpsClientBoundary.require(trustLocation.startsWith("file:"));
        Path trustPath=Path.of(java.net.URI.create(trustLocation));
        String trustPin=env.getRequiredProperty("sentinel.f1.https.trust-store-sha256");
        byte[] trustBytes=F1HttpsClientBoundary.pinned(trustPath,trustPin);
        char[] password=env.getRequiredProperty("server.ssl.trust-store-password").toCharArray();
        try {
            KeyStore store=KeyStore.getInstance("PKCS12");
            store.load(new ByteArrayInputStream(trustBytes),password);
            verifyTrustStore(store,issuer);
        } catch (java.security.GeneralSecurityException | java.io.IOException rejected) {
            throw new IllegalArgumentException("F1_HTTPS_CONFIG_REJECTED");
        } finally { Arrays.fill(password,'\0'); }
        String rulesText=env.getProperty("sentinel.f1.https.rules",""); // Empty = handshake-only, ALL HTTP denied.
        List<String> rules=rulesText.isEmpty()?List.of():Arrays.asList(rulesText.split(",",-1));
        F1HttpsClientBoundary.require(new HashSet<>(rules).size()==rules.size());
        F1HttpsManagementProof proof=null;
        Path deploymentPath=null;String deploymentPin=null;
        if(proofEnabled.equals("true")) {
            var readTimeout=java.time.Duration.parse(env.getRequiredProperty("server.tomcat.connection-timeout"));
            F1HttpsClientBoundary.require(!readTimeout.isNegative()&&!readTimeout.isZero()
                    &&readTimeout.compareTo(java.time.Duration.ofSeconds(1))<=0);
            deploymentPath=Path.of(env.getRequiredProperty("sentinel.f1.https.proof.deployment-binding"));
            deploymentPin=env.getRequiredProperty("sentinel.f1.https.proof.deployment-sha256");
            byte[] deploymentBytes=F1HttpsClientBoundary.pinned(deploymentPath,deploymentPin);
            // The approved binding must match the actual server key-store certificate and active client policy.
            F1HttpsClientBoundary.require("PKCS12".equals(env.getRequiredProperty("server.ssl.key-store-type")));
            String serverLocation=env.getRequiredProperty("server.ssl.key-store");
            F1HttpsClientBoundary.require(serverLocation.startsWith("file:"));
            Path serverPath=Path.of(java.net.URI.create(serverLocation));
            String serverPin=env.getRequiredProperty("sentinel.f1.https.proof.server-key-store-sha256");
            byte[] serverBytes=F1HttpsClientBoundary.pinned(serverPath,serverPin);
            char[] serverPassword=env.getRequiredProperty("server.ssl.key-store-password").toCharArray();
            try {
                KeyStore serverStore=KeyStore.getInstance("PKCS12");
                serverStore.load(new ByteArrayInputStream(serverBytes),serverPassword);
                var serverCertificate=serverStore.getCertificate(env.getRequiredProperty("server.ssl.key-alias"));
                F1HttpsClientBoundary.require(serverCertificate instanceof X509Certificate);
                String binding="f1-https-deployment-binding-v1\n"+env.getRequiredProperty("sentinel.f1.https.project")+"\n"
                    +F1HttpsClientBoundary.hash(serverCertificate.getEncoded())+"\n"
                    +env.getRequiredProperty("sentinel.f1.https.client-leaf-sha256")+"\n"+pin+"\n"+trustPin+"\n";
                F1HttpsClientBoundary.require(Arrays.equals(deploymentBytes,binding.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
            } catch(java.security.GeneralSecurityException|java.io.IOException rejected) {
                throw new IllegalArgumentException("F1_HTTPS_CONFIG_REJECTED");
            } finally {Arrays.fill(serverPassword,'\0');}
            var opens=java.time.Instant.parse(env.getRequiredProperty("sentinel.f1.https.proof.opens-at"));
            var expires=java.time.Instant.parse(env.getRequiredProperty("sentinel.f1.https.proof.expires-at"));
            String active=F1HttpsManagementProof.policyDigest(pin,env.getRequiredProperty("sentinel.f1.https.client-leaf-sha256"),
                    new HashSet<>(rules),deploymentPin,opens,expires);
            F1HttpsClientBoundary.require(active.equals(env.getRequiredProperty("sentinel.f1.https.proof.policy-sha256")));
            proof=new F1HttpsManagementProof(active,deploymentPin,opens,expires,Clock.systemUTC(),System::nanoTime);
            System.getLogger(F1HttpsClientConfiguration.class.getName()).log(System.Logger.Level.INFO,
                    "F1 HTTPS management proof server boot identity {0}",proof.bootIdentity());
        }
        final Path bindingPath=deploymentPath;final String bindingPin=deploymentPin;
        var boundary=new F1HttpsClientBoundary(issuer,env.getRequiredProperty("sentinel.f1.https.client-leaf-sha256"),
                new HashSet<>(rules),Clock.systemUTC(),()->{
                    F1HttpsClientBoundary.pinned(Path.of(path),pin);
                    F1HttpsClientBoundary.pinned(trustPath,trustPin);
                    if(bindingPath!=null)F1HttpsClientBoundary.pinned(bindingPath,bindingPin);
                },proof);
        registration.setFilter(boundary); return registration;
    }
    public static void verifyTrustStore(KeyStore store,X509Certificate issuer) throws java.security.GeneralSecurityException {
        F1HttpsClientBoundary.require(store.size()==1);
        String alias=store.aliases().nextElement();
        F1HttpsClientBoundary.require(store.isCertificateEntry(alias) &&
                Arrays.equals(store.getCertificate(alias).getEncoded(),issuer.getEncoded()));
    }
    @Bean
    SmartInitializingSingleton f1HttpsOrderingGuard(ListableBeanFactory beans,
            FilterRegistrationBean<Filter> f1HttpsClientRegistration) {
        return ()->{ if (f1HttpsClientRegistration.isEnabled())
            verifyOrdering(new ServletContextInitializerBeans(beans)); };
    }
    public static void verifyOrdering(Iterable<? extends ServletContextInitializer> initializers) {
        boolean boundary=false,correlation=false,telemetry=false;
        for (ServletContextInitializer initializer:initializers) {
            if (initializer instanceof AbstractFilterRegistrationBean<?> proxy
                    && !(initializer instanceof FilterRegistrationBean<?>) && proxy.isEnabled()) {
                // Includes Spring Security's DelegatingFilterProxy registration, not just raw Filters.
                F1HttpsClientBoundary.require(proxy.getOrder()>Ordered.HIGHEST_PRECEDENCE);
            }
            if (!(initializer instanceof FilterRegistrationBean<?> registration) || !registration.isEnabled()) continue;
            Filter filter=registration.getFilter();
            if (filter instanceof F1HttpsClientBoundary) {
                F1HttpsClientBoundary.require(!boundary && registration.getOrder()==Ordered.HIGHEST_PRECEDENCE);
                boundary=true;
            } else if (filter instanceof RequestCorrelationFilter || filter instanceof HttpTelemetryFilter
                    || filter.getClass().getName().startsWith("io.sentinelx.nexushr.")) {
                F1HttpsClientBoundary.require(registration.getOrder()>Ordered.HIGHEST_PRECEDENCE);
                correlation|=filter instanceof RequestCorrelationFilter;
                telemetry|=filter instanceof HttpTelemetryFilter;
            } else if (registration.getOrder()<=Ordered.HIGHEST_PRECEDENCE) {
                // Only the known metadata-only encoding filter may share this reserved slot.
                F1HttpsClientBoundary.require(filter.getClass()==org.springframework.web.filter.CharacterEncodingFilter.class
                        || filter.getClass()==org.springframework.boot.servlet.filter.OrderedCharacterEncodingFilter.class);
            }
        }
        F1HttpsClientBoundary.require(boundary && correlation && telemetry);
    }
}
