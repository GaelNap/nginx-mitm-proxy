@echo off
rem Records docs\baseline\eim-s_client.txt and eim-curl-headers.txt from the real eIM (PLAN.md section 7, M0).
rem   tools\capture-baseline.bat <eIM FQDN> [<eIM IP>] [-Port 443] [-CaFile <the eIM CI .pem>] [-OpenSsl <exe>] [-Curl <exe>]
rem Needs OpenSSL and curl.exe (Windows 10/11 ship curl.exe; OpenSSL 3.5.9 from the README's install notes).
setlocal
if "%~1"=="" (
  echo usage: capture-baseline.bat ^<eIM FQDN^> [^<eIM IP^>] [-Port 443]
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0capture-baseline.ps1" %*
pause
