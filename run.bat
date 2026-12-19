@echo off
cd /d "c:\Users\Santosh\OneDrive\Desktop\1st project"
title LIFE DROP 3.0 - Server Console
color 0C
cls
echo ========================================================
echo       LIFE DROP 3.0 - BLOOD DONATION PLATFORM
echo       "Every Drop Counts. Every Life Matters."
echo ========================================================
echo.
echo [*] Starting LIFE DROP 3.0 Web Server on Port 3000...
echo [*] Launching your browser at http://localhost:3000/ ...
echo.

start "" "http://localhost:3000/"
node server.js

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [!] Server exited or encountered an error.
    pause
)
