FROM alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce

COPY --chmod=0555 infrastructure/docker/init-telemetry-volume.sh /usr/local/bin/init-telemetry-volume

USER 0:0
ENTRYPOINT ["/usr/local/bin/init-telemetry-volume"]
