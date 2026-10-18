<#
.SYNOPSIS
  Records the two PC-side baseline files of PLAN.md §7 (M0) in docs\baseline\: an openssl s_client transcript of the
  real eIM (chain, chosen suite, max_fragment_length answer) and the response headers of a curl POST of the
  GetEimPackageRequest of public/asn1-workflow.ini (Content-Type, X-Admin-Protocol, HTTP version, framing).
  Run through capture-baseline.bat:  capture-baseline.bat <eIM FQDN> [<eIM IP>] [-Port 443] [-CaFile <the eIM's CI .pem>]
  Both outputs are text; look at them before committing (they carry the eIM's addresses and certificate).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true, Position = 0)][string]$Fqdn,
  [Parameter(Position = 1)][string]$Ip = '',
  [int]$Port = 443,
  [string]$AdminProtocol = 'gsma/rsp/v1.3.0',
  [string]$CaFile = '',
  [string]$OpenSsl = 'openssl',
  [string]$Curl = 'curl.exe'
)
# -CaFile <pem>: the CI the real eIM chains to (then curl verifies it); without it curl runs with --insecure, which is
# fine here: only the response headers are recorded, and the s_client transcript above shows the chain anyway.
$ErrorActionPreference = 'Continue'
$out = Join-Path (Split-Path -Parent $PSScriptRoot) 'docs\baseline'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$target = if ($Ip) { $Ip } else { $Fqdn }

# The GetEimPackageRequest of public/asn1-workflow.ini (card-trace's real payload): rPLMN 208-01, vendor extension.
$hex = 'BF4F3C5A10890330239311100000000768228423398000810106820302F810EB1E301C800D2B06010401 81F80201862014 0AA10B300981 01FF8301FF8401FF' -replace '\s', ''
$bytes = [byte[]]::new($hex.Length / 2)
for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring(2 * $i, 2), 16) }
$der = Join-Path $out 'getEimPackageRequest.der'
[System.IO.File]::WriteAllBytes($der, $bytes)

$sclient = Join-Path $out 'eim-s_client.txt'
Write-Host "s_client -> $sclient"
@(
  "# openssl s_client against ${target}:${Port}, SNI $Fqdn, as the eUICC offers it (TLS 1.2, ECDHE-ECDSA, P-256, max_fragment_length 512)",
  "# recorded $(Get-Date -Format s) with $(& $OpenSsl version)",
  ''
) | Set-Content -LiteralPath $sclient
'Q' | & $OpenSsl s_client -connect "${target}:${Port}" -servername $Fqdn -tls1_2 -cipher 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384' -curves prime256v1 -sigalgs 'ECDSA+SHA256' -maxfraglen 512 -showcerts -tlsextdebug -msg 2>&1 | Add-Content -LiteralPath $sclient
'' | Add-Content -LiteralPath $sclient
'# --- without pinning anything (what the server prefers) ---' | Add-Content -LiteralPath $sclient
'Q' | & $OpenSsl s_client -connect "${target}:${Port}" -servername $Fqdn -showcerts 2>&1 | Add-Content -LiteralPath $sclient

$headers = Join-Path $out 'eim-curl-headers.txt'
Write-Host "curl POST -> $headers"
[string[]]$resolve = @()
if ($Ip) { $resolve = @('--resolve', "${Fqdn}:${Port}:${Ip}") }
[string[]]$trust = if ($CaFile) { @('--cacert', $CaFile) } else { @('--insecure') }
@(
  "# curl -v POST of the GetEimPackageRequest of public/asn1-workflow.ini to https://${Fqdn}:${Port}/gsma/rsp2/asn1 (the EID is not this eIM's: an eimPackageError is a normal answer)",
  "# recorded $(Get-Date -Format s)",
  ''
) | Set-Content -LiteralPath $headers
$resp = Join-Path $out 'eim-response.der'
Remove-Item -LiteralPath $resp -ErrorAction SilentlyContinue
& $Curl -sS -v @resolve @trust --tlsv1.2 --tls-max 1.2 -H 'Content-Type: application/x-gsma-rsp-asn1' -H "X-Admin-Protocol: $AdminProtocol" -H 'User-Agent: gsma-rsp-ipae' --data-binary "@$der" "https://${Fqdn}:${Port}/gsma/rsp2/asn1" --output $resp 2>&1 | Add-Content -LiteralPath $headers
if (Test-Path -LiteralPath $resp) {
  $rb = [System.IO.File]::ReadAllBytes($resp)
  "# response body: $($rb.Length) byte(s): $(($rb | Select-Object -First 32 | ForEach-Object { $_.ToString('X2') }) -join ' ')" | Add-Content -LiteralPath $headers
}
Write-Host 'Done. Review both files, then commit them; eim-response.der and getEimPackageRequest.der stay out of git (*.der).'
