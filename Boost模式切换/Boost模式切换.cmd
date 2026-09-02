@echo off
chcp 65001 >nul
set "BOOST_SWITCHER_PATH=%~dp0Boost模式切换.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$text = [IO.File]::ReadAllText($env:BOOST_SWITCHER_PATH, [Text.UTF8Encoding]::new($false)); & ([ScriptBlock]::Create($text))"
set "BOOST_SWITCHER_PATH="
pause
