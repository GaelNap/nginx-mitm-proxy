<#
.SYNOPSIS
  Creates the test PKI of PLAN.md §4.8 / A.5: a test CI root, a sub-CA, the CERT.EIM.TLS-like leaf nginx serves,
  and the leaf of tools/eim-stub.mjs. Run it through make-test-pki.bat (execution policy) or:
    powershell -NoProfile -ExecutionPolicy Bypass -File make-test-pki.ps1 [-Fqdn eim.test.example] [-EimId ...]
      [-Curve prime256v1|brainpoolP256r1] [-Days 398] [-ReuseKey <pkcs8.key>] [-NoRid] [-Force] [-OpenSsl <exe>]

  Defaults come from ..\local-bridge\lab.ini ([eim] fqdn, [eim] eim_id, [front] curve). Keys and certificates are
  written next to this script (lab.ini [paths] pki_dir) and are gitignored.

  An existing ci-root.key / eim-subca.key / eim-tls.key is KEPT and only the certificates are re-issued, so the
  CI the eUICC was provisioned with (trustedCertificateTls) or the leaf key it pins (trustedEimPkTls) survive a
  re-run; -Force throws everything away. -ReuseKey signs the leaf over a key you already have (the pinned one).

  Needs OpenSSL >= 3.4 (-not_before). Verified with OpenSSL 3.5.9.
#>
[CmdletBinding()]
param(
  [string]$Fqdn,
  [string]$EimId,
  [ValidateSet('prime256v1', 'brainpoolP256r1')]
  [string]$Curve,
  [int]$Days = 398,
  [string]$ReuseKey,
  [switch]$NoRid,
  [switch]$Force,
  [string]$OpenSsl = 'openssl',
  [string]$OutDir = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

function Read-Ini([string]$path) {
  # key = value ; comment  — same syntax as card-trace's INI files; returns @{ section = @{ key = value } }
  $ini = @{}; $section = ''
  if (-not (Test-Path -LiteralPath $path)) { return $ini }
  foreach ($raw in Get-Content -LiteralPath $path) {
    $line = $raw.Trim()
    if ($line -eq '' -or $line.StartsWith(';') -or $line.StartsWith('#')) { continue }
    if ($line -match '^\[(.+)\]$') { $section = $Matches[1].Trim(); if (-not $ini.ContainsKey($section)) { $ini[$section] = @{} }; continue }
    $eq = $line.IndexOf('=')
    if ($eq -lt 1) { continue }
    $key = $line.Substring(0, $eq).Trim()
    $value = $line.Substring($eq + 1)
    $cut = $value.IndexOfAny(@(';', '#'))
    if ($cut -ge 0) { $value = $value.Substring(0, $cut) }
    if (-not $ini.ContainsKey($section)) { $ini[$section] = @{} }
    $ini[$section][$key] = $value.Trim()
  }
  return $ini
}

function Ini-Get($ini, [string]$section, [string]$key, [string]$default) {
  if ($ini.ContainsKey($section) -and $ini[$section].ContainsKey($key) -and $ini[$section][$key] -ne '') { return $ini[$section][$key] }
  return $default
}

function Invoke-OpenSsl([string[]]$arguments) {
  # One openssl call; stderr is shown as is (openssl writes progress there), a non-zero exit stops the script.
  Write-Host ("  openssl " + ($arguments -join ' ')) -ForegroundColor DarkGray
  & $OpenSsl @arguments
  if ($LASTEXITCODE -ne 0) { throw "openssl $($arguments[0]) failed with exit code $LASTEXITCODE" }
}

function Capture-OpenSsl([string[]]$arguments) {
  $out = & $OpenSsl @arguments 2>&1 | ForEach-Object { "$_" }
  if ($LASTEXITCODE -ne 0) { throw ("openssl $($arguments[0]) failed with exit code ${LASTEXITCODE}: " + ($out -join ' ')) }
  return ($out -join "`n")
}

function New-EcKey([string]$path, [string]$paramCurve) {
  Invoke-OpenSsl @('genpkey', '-algorithm', 'EC', '-pkeyopt', "ec_paramgen_curve:$paramCurve", '-pkeyopt', 'ec_param_enc:named_curve', '-out', $path)
}

# ---------------------------------------------------------------------------------------------------------------
# 0. Parameters and OpenSSL version
# ---------------------------------------------------------------------------------------------------------------
$labIni = Read-Ini (Join-Path (Split-Path -Parent $PSScriptRoot) 'local-bridge\lab.ini')
if (-not $Fqdn) { $Fqdn = Ini-Get $labIni 'eim' 'fqdn' 'eim.test.example' }
if (-not $EimId) { $EimId = Ini-Get $labIni 'eim' 'eim_id' $Fqdn }
if (-not $Curve) {
  $Curve = Ini-Get $labIni 'front' 'curve' 'prime256v1'
  if ($Curve -notin @('prime256v1', 'brainpoolP256r1')) { throw "lab.ini [front] curve = ${Curve}: the test chain needs one curve, prime256v1 or brainpoolP256r1 (pass -Curve)" }
}
$paramCurve = if ($Curve -eq 'prime256v1') { 'P-256' } else { 'brainpoolP256r1' }

$versionText = Capture-OpenSsl @('version')
if ($versionText -notmatch 'OpenSSL (\d+)\.(\d+)\.(\d+)') { throw "cannot read the OpenSSL version from '$versionText' ($OpenSsl)" }
$ver = [version]("{0}.{1}.{2}" -f $Matches[1], $Matches[2], $Matches[3])
if ($ver -lt [version]'3.4.0') {
  throw "OpenSSL $ver found ($OpenSsl); 3.4 or later is needed for 'openssl x509 -not_before'. Install OpenSSL 3.5.9 LTS (FireDaemon's download page or Shining Light's Win64OpenSSL_Light-3_5_9) and pass -OpenSsl <path> if it is not on PATH."
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Push-Location $OutDir
try {
  $env:EIM_ID = $EimId
  $env:EIM_FQDN = $Fqdn
  $notBefore = (Get-Date).ToUniversalTime().AddDays(-1).ToString('yyyyMMddHHmmss') + 'Z'

  Write-Host "Test PKI in $OutDir — OpenSSL $ver, curve $Curve ($paramCurve), eimFqdn $Fqdn, eimId $EimId, leaf $Days days from $notBefore"

  if ($Force) {
    Get-ChildItem -LiteralPath $OutDir -File | Where-Object { $_.Extension -in @('.key', '.pem', '.csr', '.der', '.srl') } | Remove-Item -Force
    Write-Host "  -Force: previous keys and certificates removed"
  }

  # -------------------------------------------------------------------------------------------------------------
  # 1. Test CI root (kept when present: the eUICC may already be provisioned with it)
  # -------------------------------------------------------------------------------------------------------------
  if (Test-Path -LiteralPath 'ci-root.key') {
    Write-Host "ci-root.key exists — keeping the CI (and its certificate when present); -Force replaces it" -ForegroundColor Yellow
  } else {
    New-EcKey 'ci-root.key' $paramCurve
  }
  if (-not (Test-Path -LiteralPath 'ci-root.pem')) {
    Invoke-OpenSsl @('req', '-new', '-x509', '-key', 'ci-root.key', '-sha256', '-days', '10957', '-set_serial', '0x01', '-config', 'ci-root.cnf', '-extensions', 'v3_ci', '-out', 'ci-root.pem')
  }

  # -------------------------------------------------------------------------------------------------------------
  # 2. Sub-CA (open question 2: the real CERT.EIM.TLS is issued through one)
  # -------------------------------------------------------------------------------------------------------------
  if (-not (Test-Path -LiteralPath 'eim-subca.key')) { New-EcKey 'eim-subca.key' $paramCurve }
  if (-not (Test-Path -LiteralPath 'eim-subca.pem')) {
    Invoke-OpenSsl @('req', '-new', '-key', 'eim-subca.key', '-config', 'eim-subca.cnf', '-out', 'eim-subca.csr')
    Invoke-OpenSsl @('x509', '-req', '-in', 'eim-subca.csr', '-CA', 'ci-root.pem', '-CAkey', 'ci-root.key', '-set_serial', '0x02', '-days', '3650', '-sha256', '-extfile', 'eim-subca.cnf', '-extensions', 'v3_subca', '-out', 'eim-subca.pem')
  }

  # -------------------------------------------------------------------------------------------------------------
  # 3. The eIM TLS leaf key (the one the eUICC pins when its anchor is trustedEimPkTls)
  # -------------------------------------------------------------------------------------------------------------
  if ($ReuseKey) {
    if (-not (Test-Path -LiteralPath $ReuseKey)) { throw "-ReuseKey ${ReuseKey}: file not found" }
    Copy-Item -LiteralPath $ReuseKey -Destination 'eim-tls.key' -Force
    Write-Host "  leaf key taken from $ReuseKey"
  } elseif (Test-Path -LiteralPath 'eim-tls.key') {
    Write-Host "eim-tls.key exists — keeping the leaf key (trustedEimPkTls pins it); -Force or -ReuseKey replaces it" -ForegroundColor Yellow
  } else {
    New-EcKey 'eim-tls.key' $paramCurve
  }
  Invoke-OpenSsl @('pkey', '-in', 'eim-tls.key', '-pubout', '-out', 'eim-tls.pub.pem')

  # -------------------------------------------------------------------------------------------------------------
  # 4. CERT.EIM.TLS-like leaves: issued by the CI (chain = leaf), by the sub-CA (chain = leaf+subca), and the
  #    non-conformant A/B variant without the registeredID SAN entry (-NoRid)
  # -------------------------------------------------------------------------------------------------------------
  Invoke-OpenSsl @('req', '-new', '-key', 'eim-tls.key', '-config', 'eim-tls.cnf', '-out', 'eim-tls.csr')
  Invoke-OpenSsl @('x509', '-req', '-in', 'eim-tls.csr', '-CA', 'ci-root.pem', '-CAkey', 'ci-root.key', '-set_serial', '0x0901', '-not_before', $notBefore, '-days', "$Days", '-sha256', '-extfile', 'eim-tls.cnf', '-extensions', 'v3_eim_tls', '-out', 'eim-tls.pem')
  Invoke-OpenSsl @('x509', '-req', '-in', 'eim-tls.csr', '-CA', 'eim-subca.pem', '-CAkey', 'eim-subca.key', '-set_serial', '0x0902', '-not_before', $notBefore, '-days', "$Days", '-sha256', '-extfile', 'eim-tls.cnf', '-extensions', 'v3_eim_tls', '-out', 'eim-tls-subca.pem')
  # nginx ssl_certificate for chain = leaf+subca: leaf first, then the sub-CA (the other order fails nginx -t with "key values mismatch")
  Set-Content -LiteralPath 'eim-mitm-chain.pem' -Value ((Get-Content -LiteralPath 'eim-tls-subca.pem' -Raw) + (Get-Content -LiteralPath 'eim-subca.pem' -Raw)) -NoNewline
  if ($NoRid) {
    Invoke-OpenSsl @('x509', '-req', '-in', 'eim-tls.csr', '-CA', 'ci-root.pem', '-CAkey', 'ci-root.key', '-set_serial', '0x0903', '-not_before', $notBefore, '-days', "$Days", '-sha256', '-extfile', 'eim-tls.cnf', '-extensions', 'v3_eim_tls_norid', '-out', 'eim-tls-norid.pem')
  }

  # -------------------------------------------------------------------------------------------------------------
  # 5. Leaf of tools/eim-stub.mjs (plays the real eIM; mitmproxy verifies it against ci-root.pem with SNI = eimFqdn)
  # -------------------------------------------------------------------------------------------------------------
  if (-not (Test-Path -LiteralPath 'eim-stub.key')) { New-EcKey 'eim-stub.key' $paramCurve }
  Invoke-OpenSsl @('req', '-new', '-key', 'eim-stub.key', '-config', 'eim-tls.cnf', '-out', 'eim-stub.csr')
  Invoke-OpenSsl @('x509', '-req', '-in', 'eim-stub.csr', '-CA', 'ci-root.pem', '-CAkey', 'ci-root.key', '-set_serial', '0x0A01', '-not_before', $notBefore, '-days', "$Days", '-sha256', '-extfile', 'eim-tls.cnf', '-extensions', 'v3_eim_stub', '-out', 'eim-stub.pem')

  # -------------------------------------------------------------------------------------------------------------
  # 6. Checks (the acceptance test of PLAN §4.8) and the values to provision
  # -------------------------------------------------------------------------------------------------------------
  Write-Host ''
  Write-Host 'Verification:'
  Invoke-OpenSsl @('verify', '-CAfile', 'ci-root.pem', '-purpose', 'sslserver', '-verify_hostname', $Fqdn, 'eim-tls.pem')
  Invoke-OpenSsl @('verify', '-CAfile', 'ci-root.pem', '-untrusted', 'eim-subca.pem', '-purpose', 'sslserver', '-verify_hostname', $Fqdn, 'eim-tls-subca.pem')
  Invoke-OpenSsl @('verify', '-CAfile', 'eim-subca.pem', '-partial_chain', '-purpose', 'sslserver', '-verify_hostname', $Fqdn, 'eim-tls-subca.pem')
  Invoke-OpenSsl @('verify', '-CAfile', 'eim-tls.pem', '-partial_chain', '-purpose', 'sslserver', '-verify_hostname', $Fqdn, 'eim-tls.pem')
  Invoke-OpenSsl @('verify', '-CAfile', 'ci-root.pem', '-purpose', 'sslserver', '-verify_hostname', $Fqdn, 'eim-stub.pem')
  if ($NoRid) { Invoke-OpenSsl @('verify', '-CAfile', 'ci-root.pem', '-purpose', 'sslserver', '-verify_hostname', $Fqdn, 'eim-tls-norid.pem') }

  Invoke-OpenSsl @('pkey', '-in', 'eim-tls.key', '-pubout', '-outform', 'DER', '-out', 'eim-tls.pub.der')
  # The uncompressed point (04 || X || Y) is the last 65 bytes of a P-256 / brainpoolP256r1 SubjectPublicKeyInfo.
  $pubDer = [System.IO.File]::ReadAllBytes((Join-Path $OutDir 'eim-tls.pub.der'))
  $point = ($pubDer[($pubDer.Length - 65)..($pubDer.Length - 1)] | ForEach-Object { $_.ToString('X2') }) -join ''
  $ski = Capture-OpenSsl @('x509', '-in', 'ci-root.pem', '-noout', '-ext', 'subjectKeyIdentifier')

  Write-Host ''
  Write-Host 'Values to provision in the eUICC (EimConfigurationData.trustedPublicKeyDataTls):'
  Write-Host ("  trustedCertificateTls (anchor = CI)     : ci-root.pem  — " + ($ski -replace '\s+', ' ').Trim() + '  (= euiccCiPKId)')
  Write-Host  '  trustedCertificateTls (anchor = sub-CA) : eim-subca.pem'
  Write-Host  "  trustedEimPkTls (pinned key)            : eim-tls.pub.pem, uncompressed point $point"
  Write-Host ''
  Write-Host 'Files for lab.ini: [front] chain = leaf -> eim-tls.pem + eim-tls.key; chain = leaf+subca -> eim-mitm-chain.pem + eim-tls.key;'
  Write-Host '[eim] trusted_ca = ci-root.pem (mitmproxy verifies the real eIM, or tools/eim-stub.mjs with eim-stub.pem / eim-stub.key).'
} finally {
  Pop-Location
}
