@echo off
rem Creates the test PKI (test CI root, sub-CA, the eIM TLS leaf nginx serves, the eIM stub's leaf) with OpenSSL,
rem see make-test-pki.ps1 and PLAN.md section 4.8. Double-clicking a .ps1 opens Notepad and a fresh Windows 11
rem has the Restricted execution policy: this wrapper runs the script with -ExecutionPolicy Bypass for this call.
rem Arguments are passed through, e.g.  make-test-pki.bat -Fqdn eim.lab.example -NoRid
rem                                      make-test-pki.bat -ReuseKey C:\keys\eim-tls.key    (trustedEimPkTls: the pinned key)
rem Needs OpenSSL 3.4+ on PATH (3.5.9 LTS recommended), or pass -OpenSsl "C:\Program Files\OpenSSL\bin\openssl.exe".
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0make-test-pki.ps1" %*
if errorlevel 1 (
  echo.
  echo make-test-pki.ps1 failed - see the messages above.
)
pause
