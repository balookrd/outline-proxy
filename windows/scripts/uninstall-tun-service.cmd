@echo off
setlocal
set "PS1=%~dp0uninstall-tun-service.ps1"
if not exist "%PS1%" (
    echo uninstall-tun-service.ps1 not found next to this script.
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS1%"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo Failed to uninstall OutlineProxyTun service ^(exit code %RC%^).
    pause
)
exit /b %RC%
