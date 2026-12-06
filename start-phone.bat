@echo off
setlocal
cd /d "%~dp0"

where node >nul 2>nul
if %errorlevel% neq 0 (
    echo [HATA] Node.js bulunamadi. Lutfen https://nodejs.org adresinden Node.js 20+ kurun.
    pause
    exit /b 1
)

node scripts\phone-bridge.js %*
endlocal
