@echo off
rem Who holds TCP 443 / 8080 / 8734 / 8735 and UDP 53, which Windows excluded port ranges cover them, and which
rem adapter carries the default route (PLAN.md section 4.3 and 8). No administrator rights needed.
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-ports.ps1" %*
pause
