@echo off
title AI VPN Scanner - Web UI
cd /d "%~dp0"
if "%PORT%"=="" set "PORT=3333"
echo Starting AI VPN Scanner Web UI...
start http://127.0.0.1:%PORT%
node index.js --web
pause
