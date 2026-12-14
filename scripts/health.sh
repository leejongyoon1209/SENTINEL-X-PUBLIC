#!/bin/sh
set -eu
port="${NGINX_PORT:-8080}"
base_url="http://localhost:${port}"

for path in \
  /api/nexus/actuator/health/readiness \
  /api/collector/actuator/health/readiness \
  /api/core/actuator/health/readiness \
  /api/features/health/ready \
  /api/detection/health/ready \
  /; do
  curl -fsS "${base_url}${path}"
  printf '\n'
done

curl -fsSI "${base_url}/" | grep -qi '^X-Request-ID:'
