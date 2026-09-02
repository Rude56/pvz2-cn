param(
    [Parameter(Mandatory = $true)]
    [string]$DeviceSerial
)

$ErrorActionPreference = "Stop"
$serviceRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$packageRoot = Split-Path -Parent $serviceRoot
$adbTool = Join-Path $packageRoot "工具\platform-tools\adb.exe"
$downloadRoot = Join-Path $serviceRoot "downloads"
$downloadedApk = Join-Path $downloadRoot "PvZ2-Reflourished-1.4.2-private-server.downloaded.apk"
$apkUrl = "http://127.0.0.1:8787/apk/PvZ2-Reflourished-1.4.2-private-server.apk"

New-Item -ItemType Directory -Path $downloadRoot -Force | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri $apkUrl -OutFile $downloadedApk

$manifest = Invoke-RestMethod -Uri "http://127.0.0.1:8787/manifest.json"
$actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $downloadedApk).Hash.ToLowerInvariant()
if ($actualHash -ne $manifest.apk.sha256) {
    throw "Downloaded APK hash mismatch"
}

if ($DeviceSerial -match ":\d+$") {
    & $adbTool connect $DeviceSerial | Out-Host
}
& $adbTool -s $DeviceSerial get-state | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "Device is not online"
}

& $adbTool -s $DeviceSerial reverse tcp:8787 tcp:8787 | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "Could not create the private download tunnel"
}

& $adbTool -s $DeviceSerial shell am force-stop com.ea.game.pvz2_rfl
& $adbTool -s $DeviceSerial install -r $downloadedApk | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "APK update failed"
}

Write-Output "Updated from server-downloaded APK"
Write-Output "SHA256=$actualHash"
