@echo off
title AI VPN Scanner - Web UI
cd /d "%~dp0"
if "%PORT%"=="" set "PORT=3333"
echo Starting AI VPN Scanner Web UI...
start http://localhost:%PORT%
node index.js --web
pause
