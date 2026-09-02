$ErrorActionPreference = "Stop"

$switcherScriptPath = if ($env:BOOST_SWITCHER_PATH) {
    $env:BOOST_SWITCHER_PATH
} else {
    $MyInvocation.MyCommand.Path
}
$switcherRoot = Split-Path -Parent $switcherScriptPath
$packageRoot = Split-Path -Parent $switcherRoot
$adb = Join-Path $packageRoot "工具/platform-tools/adb.exe"
$deviceFile = Join-Path $switcherRoot "device.txt"
$packageName = "com.ea.game.pvz2_rfl"
$saveDirectory = "/sdcard/Android/data/$packageName/files/No_Backup"

$modes = @{
    "1" = @{
        Name = "平衡模式"
        Apk = "PvZ2-Reflourished-1.4.2-Boost模式-平衡.apk"
        Description = "全局强化关闭；钻石永久解锁和花园成熟植物生效；解除关卡限制。"
    }
    "2" = @{
        Name = "原版限制模式"
        Apk = "PvZ2-Reflourished-1.4.2-Boost模式-原版限制.apk"
        Description = "全局强化关闭；钻石永久解锁和花园成熟植物生效；保留关卡限制。"
    }
    "3" = @{
        Name = "全局强化模式"
        Apk = "PvZ2-Reflourished-1.4.2-Boost模式-全局强化.apk"
        Description = "所有具备原生 Boost 定义的植物始终强化；解除关卡限制。"
    }
}

if (-not (Test-Path -LiteralPath $adb)) {
    throw "找不到 ADB：$adb"
}
if (-not (Test-Path -LiteralPath $deviceFile)) {
    throw "找不到设备地址文件：$deviceFile"
}

$device = (Get-Content -LiteralPath $deviceFile -Raw).Trim()
if (-not $device) {
    throw "device.txt 中没有设备地址。"
}

Write-Host ""
Write-Host "PvZ2 Reflourished Boost 模式切换"
Write-Host "===================================="
foreach ($number in "1", "2", "3") {
    Write-Host "$number. $($modes[$number].Name)"
    Write-Host "   $($modes[$number].Description)"
}
Write-Host ""
$selection = Read-Host "请输入 1、2 或 3"
if (-not $modes.ContainsKey($selection)) {
    throw "选择无效，未执行任何操作。"
}

$selectedMode = $modes[$selection]
$apk = Join-Path (Join-Path $switcherRoot "APK") $selectedMode.Apk
if (-not (Test-Path -LiteralPath $apk)) {
    throw "找不到模式 APK：$apk"
}

Write-Host ""
Write-Host "正在连接设备 $device ..."
& $adb connect $device | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "ADB 连接失败。"
}

$deviceState = (& $adb -s $device get-state 2>&1).Trim()
if ($LASTEXITCODE -ne 0 -or $deviceState -ne "device") {
    throw "设备未在线或未授权 USB 调试：$deviceState"
}

& $adb -s $device shell pm path $packageName *> $null
$packageWasInstalled = $LASTEXITCODE -eq 0
& $adb -s $device shell test -d $saveDirectory
$saveExistedBefore = $LASTEXITCODE -eq 0

if ($packageWasInstalled) {
    & $adb -s $device shell am force-stop $packageName | Out-Null
}

Write-Host "正在切换到：$($selectedMode.Name)"
& $adb -s $device install -r $apk | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "APK 覆盖安装失败；未执行卸载或清除数据。"
}

& $adb -s $device shell test -d $saveDirectory
$saveExistsAfter = $LASTEXITCODE -eq 0
if ($saveExistedBefore -and -not $saveExistsAfter) {
    throw "安装后未找到原存档目录，已停止自动启动游戏。"
}

$modeRecord = @(
    "mode=$($selectedMode.Name)"
    "device=$device"
    "switched_at=$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
) -join [Environment]::NewLine
Set-Content -LiteralPath (Join-Path $switcherRoot "current-mode.txt") -Value $modeRecord -Encoding UTF8

& $adb -s $device shell monkey -p $packageName -c android.intent.category.LAUNCHER 1 *> $null
Write-Host ""
Write-Host "切换完成：$($selectedMode.Name)" -ForegroundColor Green
Write-Host "存档目录：$(if ($saveExistsAfter) { '已确认存在' } else { '新设备尚未创建' })"
Write-Host "未执行卸载、清除数据、OBB/CDN 修改或 Wi-Fi 配置修改。"
Write-Host "如系统安全中心弹出安装扫描提示，请手动关闭提示后再进入游戏。"
