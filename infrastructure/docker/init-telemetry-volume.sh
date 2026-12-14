#!/bin/sh
set -eu

telemetry_root=/var/lib/sentinel-x/telemetry-v2
expected_uid=10001
expected_gid=0
expected_mode=750

if [ -L "$telemetry_root" ] || [ ! -d "$telemetry_root" ]; then
    echo "telemetry volume root must be a mounted directory" >&2
    exit 1
fi

# Deliberately initialize only the mount root. Never recurse into existing runs:
# sealed evidence and its ownership/mode remain untouched on subsequent starts.
chown "$expected_uid:$expected_gid" "$telemetry_root"
chmod "$expected_mode" "$telemetry_root"

actual_uid=$(stat -c '%u' "$telemetry_root")
actual_gid=$(stat -c '%g' "$telemetry_root")
actual_mode=$(stat -c '%a' "$telemetry_root")
if [ "$actual_uid" != "$expected_uid" ] || [ "$actual_gid" != "$expected_gid" ] || \
        [ "$actual_mode" != "$expected_mode" ]; then
    echo "telemetry volume ownership initialization failed" >&2
    exit 1
fi

printf 'telemetry volume ready: uid=%s gid=%s mode=%s\n' \
    "$actual_uid" "$actual_gid" "$actual_mode"
