@echo off
rem Stops what start-proxy.bat started: nginx through its own signal (-s stop with the same -p/-c pair: nginx parses
rem the configuration to find the pid file, see PLAN.md section 4.1), then the master process tree by pid as a
rem fallback; mitmdump by its console window title (every esipa window is named "esipa mitmdump <stamp>").
setlocal
set "HERE=%~dp0"
for /f "usebackq tokens=1* delims==" %%a in (`node "%HERE%lab-conf.mjs" --env`) do set "%%a=%%b"
if not defined NGINX_EXE (echo lab-conf.mjs --env gave no values & exit /b 1)

echo nginx -s stop
"%NGINX_EXE%" -s stop -p "%NGINX_PREFIX%" -c "%NGINX_CONF%" 2>nul
timeout /t 2 /nobreak >nul
if exist "%NGINX_PREFIX%\logs\nginx.pid" (
  for /f "usebackq delims=" %%p in ("%NGINX_PREFIX%\logs\nginx.pid") do (
    echo nginx master pid %%p still has a pid file - taskkill /PID %%p /T /F
    taskkill /PID %%p /T /F >nul 2>&1
  )
)
echo mitmdump
taskkill /FI "WINDOWTITLE eq esipa mitmdump*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq esipa nginx*" /T /F >nul 2>&1
echo stopped
