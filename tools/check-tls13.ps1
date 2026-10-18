# tools/check-tls13.ps1 — the TLS 1.3 ticket test of PLAN.md §7 M4 (and §4.1): with lab.ini [front] tls13 = on the
# rendered lab.conf carries `ssl_conf_command NumTickets 0;`, and an `openssl s_client -tls1_3` against the running
# front must show no "Post-Handshake New Session Ticket arrived" line. The script renders lab.conf with tls13 = on
# into a scratch copy of lab.ini, tests and reloads nginx, runs s_client twice (with the NumTickets line, then with
# it removed) and prints both counts: 0 then 2 is the expected pair. lab.conf is rendered back from lab.ini at the end.
# Only after a 0 may tls13 = on go into lab.ini; the LE910 eUICC offers TLS 1.2 only, so the default stays off.
#
#   pwsh tools\check-tls13.ps1 [-Lab local-bridge\lab.ini] [-OpenSsl openssl]
param(
  [string]$Lab = (Join-Path $PSScriptRoot '..\local-bridge\lab.ini'),
  [string]$OpenSsl = 'openssl'
)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$labText = Get-Content -Raw $Lab
$scratch = Join-Path ([System.IO.Path]::GetTempPath()) 'esipa-lab13.ini'
($labText -replace '(?m)^tls13\s*=\s*off', 'tls13 = on') | Set-Content -NoNewline $scratch
Copy-Item (Join-Path (Split-Path $Lab) 'network.ini') (Join-Path ([System.IO.Path]::GetTempPath()) 'network.ini') -ErrorAction SilentlyContinue
$ini = @{}; $section = ''
foreach ($line in $labText -split "`n") { $t = $line.Trim(); if ($t -match '^\[(.+)\]') { $section = $Matches[1] } elseif ($t -match '^(\w+)\s*=\s*([^;#]*)') { $ini["$section.$($Matches[1])"] = $Matches[2].Trim() } }
$nginx = $ini['paths.nginx_exe']; $prefix = $ini['paths.nginx_prefix']; $pki = $ini['paths.pki_dir']; $fqdn = $ini['eim.fqdn']; $port = $ini['front.https_port']
if (-not $port) { $port = 443 }
$conf = Join-Path $root 'nginx\conf\nginx.conf'
$labConf = Join-Path $root 'nginx\conf\lab.conf'
function Render($labFile) { & node (Join-Path $root 'local-bridge\lab-conf.mjs') --lab $labFile | Out-Null }
function Tickets() {
  $out = ("`n" + 'Q') | & $OpenSsl s_client -connect "127.0.0.1:$port" -servername $fqdn -CAfile (Join-Path $pki 'ci-root.pem') -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -groups P-256 2>&1 | Out-String
  if ($out -notmatch 'TLSv1\.3') { Write-Host "  s_client did not negotiate TLS 1.3:`n$out"; return -1 }
  return ([regex]::Matches($out, 'Post-Handshake New Session Ticket arrived')).Count
}
Write-Host "Rendering lab.conf with tls13 = on ($scratch)"
Render $scratch
& $nginx -t -p $prefix -c $conf; if ($LASTEXITCODE -ne 0) { throw 'nginx -t failed' }
$running = Get-Process nginx -ErrorAction SilentlyContinue
if ($running) { & $nginx -s reload -p $prefix -c $conf } else { Start-Process $nginx -ArgumentList "-p $prefix -c $conf" -WindowStyle Hidden; Start-Sleep -Seconds 1 }
Start-Sleep -Milliseconds 800
$with = Tickets
Write-Host "NewSessionTicket with `ssl_conf_command NumTickets 0;`: $with (expected 0)"
(Get-Content $labConf | Where-Object { $_ -notmatch 'NumTickets' }) | Set-Content $labConf
& $nginx -s reload -p $prefix -c $conf; Start-Sleep -Milliseconds 800
$without = Tickets
Write-Host "NewSessionTicket without it: $without (expected 2 — stock nginx never calls SSL_CTX_set_num_tickets)"
Write-Host "Rendering lab.conf back from $Lab"
Render $Lab
& $nginx -s reload -p $prefix -c $conf
if (-not $running) { & $nginx -s stop -p $prefix -c $conf }
if ($with -eq 0) { Write-Host 'PASS: tls13 = on may be set in lab.ini (the eUICC still decides: the LE910 offers TLS 1.2 only)' } else { Write-Host 'FAIL: keep tls13 = off'; exit 1 }
