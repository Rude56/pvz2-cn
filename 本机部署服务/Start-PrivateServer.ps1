$ErrorActionPreference = "Stop"

$serviceRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$nodeRuntime = "C:\Users\bgColorGray\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe"
$pidFile = Join-Path $serviceRoot "server.pid"
$stdoutLog = Join-Path $serviceRoot "server.stdout.log"
$stderrLog = Join-Path $serviceRoot "server.stderr.log"

if (Test-Path -LiteralPath $pidFile) {
    $existingPid = [int](Get-Content -LiteralPath $pidFile -Raw).Trim()
    if (Get-Process -Id $existingPid -ErrorAction SilentlyContinue) {
        Write-Output "Server already running: PID $existingPid"
        exit 0
    }
}

$process = Start-Process -FilePath $nodeRuntime `
    -ArgumentList (Join-Path $serviceRoot "server.js") `
    -WorkingDirectory $serviceRoot `
    -WindowStyle Hidden `
    -RedirectStandardOutput $stdoutLog `
    -RedirectStandardError $stderrLog `
    -PassThru

for ($attempt = 0; $attempt -lt 40; $attempt++) {
    Start-Sleep -Milliseconds 250
    try {
        $response = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:8787/health" -TimeoutSec 2
        if ($response.StatusCode -eq 200) {
            Write-Output "Server started: PID $($process.Id)"
            Write-Output "Local URL: http://127.0.0.1:8787/"
            Write-Output "LAN URL: http://192.168.31.139:8787/"
            exit 0
        }
    } catch {}
}

throw "Server did not become healthy. Check $stderrLog"
