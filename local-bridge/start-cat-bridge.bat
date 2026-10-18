@echo off
rem Starts the CAT bridge for the esipaXplorer web app: it owns the eUICC in its PC/SC reader (card-trace's
rem pcsc-helper.cs compiled by PowerShell, exclusive mode), runs the terminal emulator and streams every APDU to the page on http://127.0.0.1:8735 (PLAN.md sections 4.3 and 4.7).
rem Nothing here needs administrator rights, so the bridge is started as you are. Set CAT_BRIDGE_ELEVATE=1 to ask
rem Windows for them once (never needed for PC/SC); refused, it starts anyway.
rem
rem An esipaXplorer page served from another site is asked about in the bridge window: type y to let it use the
rem bridge (remembered in cat-allowed-origins.txt). Arguments are passed through: --allow <origin>.
setlocal
set "CAT_SELF=%~f0"
set "CAT_ARGS=%*"
if defined CAT_BRIDGE_ELEVATE fltmc >nul 2>&1 || if defined CAT_BRIDGE_ELEVATE (
  echo Asking Windows for administrator rights ^(CAT_BRIDGE_ELEVATE is set^)...
  powershell -NoProfile -Command "$p = @{ FilePath = $env:CAT_SELF; Verb = 'RunAs' }; if ($env:CAT_ARGS) { $p.ArgumentList = $env:CAT_ARGS }; try { Start-Process @p -ErrorAction Stop; exit 0 } catch { exit 1 }" && exit /b 0
  echo Administrator rights not granted: starting without them.
)
where node >nul 2>&1 || (echo Node.js is not on PATH - install Node 26 LTS or 24 LTS from nodejs.org & pause & exit /b 1)
node "%~dp0cat-bridge.mjs" %*
pause
