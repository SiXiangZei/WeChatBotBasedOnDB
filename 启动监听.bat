@echo off
chcp 65001 >nul
title 微信自动回复
cd /d "%~dp0"

echo.
echo ========================================
echo  微信自动回复
echo ========================================
echo.
echo  监听 config.ini 里写的独立窗口。
echo  这个窗口会显示运行日志。关掉它就会停止监听。
echo.

set "PY=C:\Program Files\Python310\python.exe"
if not exist "%PY%" (
  echo 找不到 Python：%PY%
  pause
  exit /b 1
)
if not exist "%~dp0bot\wechat_bot.py" (
  echo 找不到 bot\wechat_bot.py
  pause
  exit /b 1
)

echo 启动前先清除旧的监听 ...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq 'python.exe' -or $_.Name -eq 'pythonw.exe') -and $_.CommandLine -like '*wechat_bot.py*' -and $_.CommandLine -like '* watch*' } | ForEach-Object { Write-Host ('stop PID=' + $_.ProcessId); Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
if exist "%TEMP%\wechat_watch_pid.txt" del /f /q "%TEMP%\wechat_watch_pid.txt"
echo.

echo 正在启动监听 ...
echo.
"%PY%" -u "%~dp0bot\wechat_bot.py" watch
echo.
echo 监听已结束。
pause
