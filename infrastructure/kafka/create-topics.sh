#!/bin/sh
set -eu
for topic in sentinel.raw.http sentinel.app.security sentinel.features.request sentinel.features.session sentinel.features.entity sentinel.detections sentinel.campaigns sentinel.response.commands sentinel.response.results sentinel.dead-letter sentinel.telemetry.v2.auth sentinel.telemetry.v2.http-request sentinel.telemetry.v2.http-response sentinel.telemetry.v2.application sentinel.telemetry.v2.database sentinel.telemetry.v2.system-resource sentinel.telemetry.v2.quarantine; do
  /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka:9092 --create --if-not-exists --topic "$topic" --partitions 1 --replication-factor 1
done

