@echo off
setlocal
title VietSage Station - Local Dev (Auto Reload)
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-dev.ps1" %*
if errorlevel 1 (
    echo.
    echo [LOI] Khong the khoi chay VietSage Tram le tan (Local Dev).
    pause
    exit /b %errorlevel%
)
