param(
    [string]$InitImage = "sentinel-x-telemetry-volume-init:readiness-test",
    [string]$CollectorImage = "sentinel-x-event-collector:latest"
)

$ErrorActionPreference = "Stop"
$volumeName = "sentinel-x-telemetry-volume-test-$([guid]::NewGuid().ToString('N'))"

function Invoke-Docker {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments)
    & docker @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "docker $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

try {
    Invoke-Docker build --pull=false --tag $InitImage --file infrastructure/docker/telemetry-volume-init.Dockerfile .
    Invoke-Docker volume create $volumeName
    Invoke-Docker run --rm --network none --read-only --user 0:0 `
        --cap-drop ALL --cap-add CHOWN --cap-add FOWNER `
        --security-opt no-new-privileges `
        --mount "type=volume,source=$volumeName,target=/var/lib/sentinel-x/telemetry-v2,volume-nocopy" `
        $InitImage

    $uid = & docker run --rm --network none --user 10001:0 --entrypoint id $CollectorImage -u
    $gid = & docker run --rm --network none --user 10001:0 --entrypoint id $CollectorImage -g
    $rootState = & docker run --rm --network none --user 10001:0 --entrypoint stat `
        --mount "type=volume,source=$volumeName,target=/var/lib/sentinel-x/telemetry-v2,volume-nocopy" `
        $CollectorImage -c "%u:%g:%a" /var/lib/sentinel-x/telemetry-v2
    if ($uid -ne "10001" -or $gid -ne "0" -or $rootState -ne "10001:0:750") {
        throw "unexpected runtime identity or volume state: uid=$uid gid=$gid root=$rootState"
    }
    $runRoot = "/var/lib/sentinel-x/telemetry-v2/runs/runtime-identity-test"
    & docker run --rm --network none --user 10001:0 --entrypoint mkdir `
        --mount "type=volume,source=$volumeName,target=/var/lib/sentinel-x/telemetry-v2,volume-nocopy" `
        $CollectorImage -p "$runRoot/canonical"
    if ($LASTEXITCODE -ne 0) {
        throw "non-root run-directory creation failed with exit code $LASTEXITCODE"
    }
    $writeCommand = 'printf ''{"readiness":"READINESS_SMOKE_ONLY"}\n'' > /var/lib/sentinel-x/telemetry-v2/runs/runtime-identity-test/canonical/probe.jsonl'
    & docker run --rm --network none --user 10001:0 --entrypoint sh `
        --mount "type=volume,source=$volumeName,target=/var/lib/sentinel-x/telemetry-v2,volume-nocopy" `
        $CollectorImage -c $writeCommand
    if ($LASTEXITCODE -ne 0) {
        throw "non-root canonical evidence write failed with exit code $LASTEXITCODE"
    }
    $beforeLine = & docker run --rm --network none --user 10001:0 --entrypoint sha256sum `
        --mount "type=volume,source=$volumeName,target=/var/lib/sentinel-x/telemetry-v2,volume-nocopy" `
        $CollectorImage "$runRoot/canonical/probe.jsonl"
    if ($LASTEXITCODE -ne 0) {
        throw "non-root collector write probe failed with exit code $LASTEXITCODE"
    }
    $before = $beforeLine.Split(" ")[0]

    # Re-running init must not recurse into or mutate an existing evidence tree.
    Invoke-Docker run --rm --network none --read-only --user 0:0 `
        --cap-drop ALL --cap-add CHOWN --cap-add FOWNER `
        --security-opt no-new-privileges `
        --mount "type=volume,source=$volumeName,target=/var/lib/sentinel-x/telemetry-v2,volume-nocopy" `
        $InitImage
    $after = & docker run --rm --network none --user 10001:0 --entrypoint sha256sum `
        --mount "type=volume,source=$volumeName,target=/var/lib/sentinel-x/telemetry-v2,volume-nocopy" `
        $CollectorImage /var/lib/sentinel-x/telemetry-v2/runs/runtime-identity-test/canonical/probe.jsonl
    if ($LASTEXITCODE -ne 0 -or ($after.Split(" ")[0] -ne $before)) {
        throw "initializer changed existing evidence"
    }

    Write-Output "PASS volume=$volumeName runtime_uid=10001 runtime_gid=0 root_mode=750 evidence_sha256=$before"
}
finally {
    & docker volume rm --force $volumeName | Out-Null
}
