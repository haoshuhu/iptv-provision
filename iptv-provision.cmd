@echo off
setlocal
set "PYTHONUTF8=1"
rem Real-time capture needs elevation.  Offline --pcap mode does not.
where py >nul 2>&1
if not errorlevel 1 goto check_elevation
where python >nul 2>&1
if errorlevel 1 goto no_python

:check_elevation
if "%~1"=="" (
    net session >nul 2>&1
    if errorlevel 1 (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
        exit /b
    )
)

py -3 -c "import sys" >nul 2>&1
if errorlevel 1 goto try_python
py -3 "%~dp0iptv-provision.py" %*
set "status=%errorlevel%"
goto finish

:try_python
python -c "import sys" >nul 2>&1
if errorlevel 1 goto no_python
python "%~dp0iptv-provision.py" %*
set "status=%errorlevel%"
goto finish

:no_python
echo.
echo [iptv-provision] Python 3 was not found.
echo Run setup-windows-capture.cmd once to install Python and pycryptodome.
echo.
set "status=1"

:finish
if "%~1"=="" pause
exit /b %status%
