FROM gradle:9.2.1-jdk21 AS build
WORKDIR /workspace
COPY settings.gradle.kts build.gradle.kts gradle.properties ./
COPY apps ./apps
COPY tools/research-v2/local-asof-emission/src ./tools/research-v2/local-asof-emission/src
ARG SERVICE
RUN gradle :apps:${SERVICE}:bootJar --no-daemon

FROM eclipse-temurin:21-jre
ARG SERVICE
RUN apt-get update && apt-get install -y --no-install-recommends wget && rm -rf /var/lib/apt/lists/*
COPY --from=build /workspace/apps/${SERVICE}/build/libs/*.jar /app/app.jar
USER 10001
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
