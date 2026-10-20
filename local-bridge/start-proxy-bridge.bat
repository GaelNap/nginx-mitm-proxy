@echo off
rem Starts the proxy bridge for the esipaXplorer web app: it receives the mitmproxy addon's records, tails nginx's
rem logs, owns the session folder and streams everything to the page on http://127.0.0.1:8734 (PLAN.md section 4.3).
rem Nothing here needs administrator rights, so the bridge is started as you are. Set PROXY_BRIDGE_ELEVATE=1 to ask
rem Windows for them once (for the optional netsh / Npcap helpers of later milestones); refused, it starts anyway.
rem
rem An esipaXplorer page served from another site is asked about in the bridge window: type y to let it use the
rem bridge (remembered in proxy-allowed-origins.txt). Arguments are passed through: --allow <origin>, --session <dir>.
setlocal
set "PROXY_SELF=%~f0"
set "PROXY_ARGS=%*"
if defined PROXY_BRIDGE_ELEVATE fltmc >nul 2>&1 || if defined PROXY_BRIDGE_ELEVATE (
  echo Asking Windows for administrator rights ^(PROXY_BRIDGE_ELEVATE is set^)...
  powershell -NoProfile -Command "$p = @{ FilePath = $env:PROXY_SELF; Verb = 'RunAs' }; if ($env:PROXY_ARGS) { $p.ArgumentList = $env:PROXY_ARGS }; try { Start-Process @p -ErrorAction Stop; exit 0 } catch { exit 1 }" && exit /b 0
  echo Administrator rights not granted: starting without them.
)
where node >nul 2>&1 || (echo Node.js is not on PATH - install Node 26 LTS or 24 LTS from nodejs.org & pause & exit /b 1)
node "%~dp0proxy-bridge.mjs" %*
pause
