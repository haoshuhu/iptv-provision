@echo off
setlocal
rem Real-time capture needs elevation.  Offline --pcap mode does not.
if "%~1"=="" (
    net session >nul 2>&1
    if errorlevel 1 (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
        exit /b
    )
)
where py >nul 2>&1
if not errorlevel 1 (
    py -3 "%~dp0iptv-provision.py" %*
) else (
    python "%~dp0iptv-provision.py" %*
)
set "status=%errorlevel%"
if "%~1"=="" pause
exit /b %status%
