@echo off
rem The TLS 1.3 ticket test (PLAN.md M4): see tools\check-tls13.ps1.
where pwsh >nul 2>&1 && (pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-tls13.ps1" %*) || (powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-tls13.ps1" %*)
pause
