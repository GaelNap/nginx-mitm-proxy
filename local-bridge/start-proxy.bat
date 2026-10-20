@echo off
rem Starts the proxy by hand - the manual path of PLAN.md section 7 (M0), for the days before proxy-bridge.mjs exists:
rem   1. renders nginx\conf\lab.conf from lab.ini (node local-bridge\lab-conf.mjs; bind_ip = auto is resolved and
rem      written into network.ini [bearer]);
rem   2. runs nginx -t with the repository's nginx.conf (-p prefix, -c this file);
rem   3. opens a new session folder <sessions_dir>\YYYYMMDD-HHMMSS;
rem   4. starts mitmdump in its own window (reverse mode behind nginx, the esipa_tap.py addon, the TLS key log of
rem      the eIM leg in the session folder, flows.jsonl and flows.mitm there too);
rem   5. starts nginx in its own window.
rem stop-proxy.bat stops both. Nothing here needs administrator rights (TCP 443 is not privileged on Windows);
rem Windows Defender Firewall asks once when nginx first listens on the Wi-Fi address - allow it for Private networks.
rem With the proxy bridge running (start-proxy-bridge.bat, http://127.0.0.1:8734 or PROXY_BRIDGE_URL) the session folder is
rem asked from it and the addon's records are POSTed to it; without it, flows.jsonl only (ESIPA_BRIDGE overrides).
setlocal EnableDelayedExpansion
set "HERE=%~dp0"
set "ROOT=%HERE%.."

where node >nul 2>&1 || (echo Node.js is not on PATH - install Node 26 LTS or 24 LTS from nodejs.org & goto :fail)

echo [1/5] lab.conf from lab.ini
node "%HERE%lab-conf.mjs" || goto :fail
for /f "usebackq tokens=1* delims==" %%a in (`node "%HERE%lab-conf.mjs" --env`) do set "%%a=%%b"
if not defined NGINX_EXE (echo lab-conf.mjs --env gave no values & goto :fail)

if not exist "%NGINX_EXE%" (
  echo nginx.exe not found at %NGINX_EXE% - unpack nginx-1.31.7.zip to the folder lab.ini [paths] nginx_prefix names
  goto :fail
)
if not exist "%PKI_DIR%\eim-tls.key" (
  echo %PKI_DIR%\eim-tls.key not found - run pki\make-test-pki.bat first
  goto :fail
)
where "%MITMDUMP_EXE%" >nul 2>&1 || if not exist "%MITMDUMP_EXE%" (
  echo mitmdump not found ^(%MITMDUMP_EXE%^) - install mitmproxy 12.2.3 ^(winget install -e --id mitmproxy.mitmproxy^) and reopen this console
  goto :fail
)

echo [2/5] nginx -t
"%NGINX_EXE%" -t -p "%NGINX_PREFIX%" -c "%NGINX_CONF%" || goto :fail

echo [3/5] session folder
for /f "usebackq delims=" %%s in (`powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"`) do set "STAMP=%%s"
rem When the proxy bridge runs (start-proxy-bridge.bat), it owns the session folder: ask it for a new one and send the
rem addon's records to it. Otherwise the folder is made here and the addon only writes flows.jsonl.
set "SESSION="
if not defined PROXY_BRIDGE_URL set "PROXY_BRIDGE_URL=http://127.0.0.1:8734"
for /f "usebackq delims=" %%d in (`curl.exe -s -m 3 -X POST -H "Accept: text/plain" "%PROXY_BRIDGE_URL%/session/new" 2^>nul`) do set "SESSION=%%d"
if defined SESSION (
  if not defined ESIPA_BRIDGE set "ESIPA_BRIDGE=%PROXY_BRIDGE_URL%/ingest"
  echo     proxy bridge at %PROXY_BRIDGE_URL% opened it; records go to %ESIPA_BRIDGE%
) else (
  set "SESSION=%SESSIONS_DIR%\%STAMP%"
  echo     no proxy bridge at %PROXY_BRIDGE_URL% - folder made here, records to flows.jsonl only
)
mkdir "%SESSION%" 2>nul
if not exist "%SESSION%" (echo cannot create %SESSION% & goto :fail)
copy /y "%ROOT%\nginx\conf\lab.conf" "%SESSION%\lab.conf" >nul
"%NGINX_EXE%" -T -p "%NGINX_PREFIX%" -c "%NGINX_CONF%" > "%SESSION%\nginx-T.txt" 2>&1
echo     %SESSION%

echo [4/5] mitmdump %MITM_LISTEN% -^> %EIM_UPSTREAM% ^(SNI %EIM_FQDN%, trust %TRUSTED_CA%^)
if /i "%MITM_KEYLOG%"=="on" set "MITMPROXY_SSLKEYLOGFILE=%SESSION%\sslkeys.log"
if not defined ESIPA_BRIDGE set "ESIPA_BRIDGE="
set "MITM_CMD=%MITMDUMP_EXE% --mode reverse:%EIM_UPSTREAM%@%MITM_LISTEN% --set keep_host_header=true --set esipa_sni=%EIM_FQDN% --set esipa_dir=%SESSION% --set esipa_bridge=%ESIPA_BRIDGE% --set ssl_verify_upstream_trusted_ca=%TRUSTED_CA% --set upstream_cert=false --set http2=false --set connection_strategy=lazy --set body_size_limit=8m --set tcp_timeout=%MITM_TCP_TIMEOUT_S% -s %ADDON% -w +%SESSION%\flows.mitm --set flow_detail=1"
rem lab.ini [mitm] mitmweb = on: the optional second screen on 8081 instead of mitmdump (same addon, same records); only when mitmdump_exe is the bare name
if /i "%MITM_WEB%"=="on" set "MITM_CMD=%MITM_CMD:mitmdump =mitmweb --web-port 8081 %"
start "esipa mitmdump %STAMP%" cmd /k "%MITM_CMD%"
timeout /t 2 /nobreak >nul

echo [5/5] nginx %BIND_IP%:%HTTPS_PORT% and 127.0.0.1:%HTTPS_PORT%
start "esipa nginx %STAMP%" /D "%NGINX_PREFIX%" "%NGINX_EXE%" -p "%NGINX_PREFIX%" -c "%NGINX_CONF%"
timeout /t 1 /nobreak >nul

echo.
echo Proxy started. Session folder: %SESSION%
echo   nginx     https://%BIND_IP%:%HTTPS_PORT%  (and 127.0.0.1)   logs: %NGINX_PREFIX%/logs/esipa.json.log, error.log
echo   mitmdump  %MITM_LISTEN% -^> %EIM_UPSTREAM%   records: %SESSION%\flows.jsonl   key log: %SESSION%\sslkeys.log
echo.
echo Check the front (PLAN A.7):
echo   openssl s_client -connect 127.0.0.1:%HTTPS_PORT% -servername %EIM_FQDN% -verify_hostname %EIM_FQDN% -CAfile "%PKI_DIR%\ci-root.pem" -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -curves prime256v1 -verify_return_error
echo   curl.exe -v --resolve %EIM_FQDN%:%HTTPS_PORT%:127.0.0.1 --cacert "%PKI_DIR%\ci-root.pem" --tlsv1.2 --tls-max 1.2 -H "Content-Type: application/x-gsma-rsp-asn1" -H "X-Admin-Protocol: %ADMIN_PROTOCOL%" -H "User-Agent: gsma-rsp-ipae" --data-binary @getEimPackageRequest.der https://%EIM_FQDN%:%HTTPS_PORT%/gsma/rsp2/asn1 --output response.der
echo Stop with: local-bridge\stop-proxy.bat
goto :eof

:fail
echo.
echo start-proxy.bat stopped - see the message above.
pause
exit /b 1
