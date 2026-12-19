@echo off
setlocal
set "PS1=%~dp0setup-windows-capture.ps1"
if not exist "%PS1%" (
    echo [iptv-provision] setup-windows-capture.ps1 is missing.
    set "status=1"
    goto finish
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%PS1%" %*
set "status=%errorlevel%"
:finish
if "%~1"=="" pause
exit /b %status%
