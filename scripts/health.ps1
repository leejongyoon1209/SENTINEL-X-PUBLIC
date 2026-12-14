$ErrorActionPreference = 'Stop'
$port = if ($env:NGINX_PORT) { $env:NGINX_PORT } else { '8080' }
$baseUrl = "http://localhost:$port"
$paths = @(
    '/api/nexus/actuator/health/readiness',
    '/api/collector/actuator/health/readiness',
    '/api/core/actuator/health/readiness',
    '/api/features/health/ready',
    '/api/detection/health/ready',
    '/'
)

foreach ($path in $paths) {
    $response = Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl$path" -TimeoutSec 15
    Write-Output "$path $($response.StatusCode)"
}

$root = Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/" -TimeoutSec 15
if (-not $root.Headers['X-Request-ID']) {
    throw 'Nginx response did not include X-Request-ID'
}
Write-Output "X-Request-ID $($root.Headers['X-Request-ID'])"

