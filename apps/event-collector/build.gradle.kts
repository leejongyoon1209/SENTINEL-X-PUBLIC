plugins { java; id("org.springframework.boot"); id("io.spring.dependency-management") }
java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }
dependencies {
    testImplementation(platform("org.testcontainers:testcontainers-bom:1.21.3"))
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-validation")
    implementation("org.springframework.boot:spring-boot-starter-actuator")
    implementation("org.springframework.boot:spring-boot-starter-kafka")
    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testImplementation("org.springframework.kafka:spring-kafka-test")
    testImplementation("org.testcontainers:kafka")
    testImplementation("org.testcontainers:junit-jupiter")
}
tasks.test { useJUnitPlatform() }
// Opt-in local research evidence implementation; no bean or runtime activation.
sourceSets.main { java.srcDir(rootProject.file("tools/research-v2/local-asof-emission/src")) }
sourceSets.test { resources.srcDir(rootProject.file("packages/event-schemas/examples/telemetry-v2")) }
// Exercise the existing separately deployed Ed25519 provider against current scope bytes.
sourceSets.test {
    java.srcDir(rootProject.file("tools/research-v2/local-capture-authority/src"))
    java.srcDir(rootProject.file("tools/research-v2/local-capture-authority/tests"))
}

// Version-pinned broker-handler tests use the already resolved test-runtime JARs.
// No broker/client loop or infrastructure is started; ordinary tests are unchanged.
val brokerOfflineTest by sourceSets.creating {
    compileClasspath += sourceSets.main.get().output + sourceSets.test.get().output + configurations.testRuntimeClasspath.get()
    runtimeClasspath += output + compileClasspath
}
tasks.register<Test>("brokerOfflineTest") {
    group = "verification"
    description = "Offline Kafka request/coordinator and dedicated collector boundary tests"
    testClassesDirs = brokerOfflineTest.output.classesDirs
    classpath = brokerOfflineTest.runtimeClasspath
    useJUnitPlatform()
    shouldRunAfter(tasks.test)
}

val integrationTest by sourceSets.creating {
    compileClasspath += sourceSets.main.get().output + configurations.testRuntimeClasspath.get()
    runtimeClasspath += output + compileClasspath
}
configurations[integrationTest.implementationConfigurationName].extendsFrom(configurations.testImplementation.get())
configurations[integrationTest.runtimeOnlyConfigurationName].extendsFrom(configurations.testRuntimeOnly.get())
tasks.register<Test>("integrationTest") {
    group = "verification"
    testClassesDirs = integrationTest.output.classesDirs
    classpath = integrationTest.runtimeClasspath
    useJUnitPlatform()
    shouldRunAfter(tasks.test)
}
