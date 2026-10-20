<#
.SYNOPSIS
  Who holds the lab's ports (PLAN.md §4.3 startup self-checks, §8 step 1): TCP 443 / 8080 / 8734 / 8735 listeners,
  UDP 53 endpoints, the owning process and service, and the Windows excluded port ranges (Hyper-V / WSL 2 / WinNAT)
  that make bind() fail with 10013 / EACCES while nothing listens. Run through check-ports.bat.
#>
[CmdletBinding()]
param(
  [int[]]$Tcp = @(443, 8080, 8734, 8735),
  [int[]]$Udp = @(53)
)
$ErrorActionPreference = 'SilentlyContinue'

function Describe-Pid([int]$ProcessId) {
  if ($ProcessId -eq 4) { return 'PID 4 (System: HTTP.sys — IIS / World Wide Web Publishing Service, or another kernel listener)' }
  $p = Get-Process -Id $ProcessId
  $svc = Get-CimInstance Win32_Service -Filter "ProcessId=$ProcessId" | Select-Object -ExpandProperty Name
  $name = if ($p) { $p.ProcessName } else { '?' }
  if ($svc) { return "PID $ProcessId ($name, service $($svc -join ', '))" }
  return "PID $ProcessId ($name)"
}

Write-Host "TCP listeners on $($Tcp -join ', '):"
$tcpHits = Get-NetTCPConnection -State Listen -LocalPort $Tcp
if ($tcpHits) {
  foreach ($c in $tcpHits) {
    $who = Describe-Pid $c.OwningProcess
    Write-Host ("  TCP {0}:{1} is held by {2}" -f $c.LocalAddress, $c.LocalPort, $who)
    if ($c.LocalPort -eq 443 -and $c.OwningProcess -eq 4) { Write-Host "    -> stop the World Wide Web Publishing Service (Stop-Service W3SVC) or change lab.ini [front] https_port" -ForegroundColor Yellow }
    if ($c.LocalPort -eq 8080) { Write-Host "    -> another mitmdump or a dev server: stop it or change lab.ini [mitm] listen" -ForegroundColor Yellow }
  }
} else { Write-Host '  none — free' }

Write-Host "UDP endpoints on $($Udp -join ', '):"
$udpHits = Get-NetUDPEndpoint -LocalPort $Udp
if ($udpHits) {
  foreach ($u in $udpHits) {
    $who = Describe-Pid $u.OwningProcess
    Write-Host ("  UDP {0}:{1} is held by {2}" -f $u.LocalAddress, $u.LocalPort, $who)
    if ($who -match 'SharedAccess') {
      Write-Host '    -> SharedAccess (Internet Connection Sharing, started by Mobile hotspot, WSL 2 NAT or the Hyper-V Default Switch) binds UDP 0.0.0.0:53 as LocalSystem;' -ForegroundColor Yellow
      Write-Host '       a specific-address bind by another account fails with WSAEACCES. Either Stop-Service SharedAccess for the session (elevated; cuts WSL 2 / hotspot while stopped)' -ForegroundColor Yellow
      Write-Host '       or set lab.ini [dns] port = 5300 and network.ini [policy] dns = redirect.' -ForegroundColor Yellow
    }
  }
} else { Write-Host '  none — free' }

Write-Host 'Excluded port ranges (netsh interface ipv4 show excludedportrange):'
foreach ($proto in 'tcp', 'udp') {
  $ports = if ($proto -eq 'tcp') { $Tcp } else { $Udp }
  $out = netsh interface ipv4 show excludedportrange protocol=$proto 2>&1
  $ranges = @()
  foreach ($line in $out) { if ($line -match '^\s*(\d+)\s+(\d+)\s*(\*?)') { $ranges += ,@([int]$Matches[1], [int]$Matches[2], ($Matches[3] -eq '*')) } }
  $warned = $false
  foreach ($r in $ranges) {
    foreach ($p in $ports) {
      if ($p -ge $r[0] -and $p -le $r[1]) {
        $warned = $true
        Write-Host ("  {0} {1} is inside the excluded range {2}-{3}{4}: bind() fails with 10013 / EACCES although nothing listens" -f $proto.ToUpper(), $p, $r[0], $r[1], $(if ($r[2]) { ' (administered)' } else { '' })) -ForegroundColor Yellow
        Write-Host ("    -> pick another port in lab.ini, or reserve it (elevated): net stop winnat & netsh int ipv4 add excludedportrange protocol={0} startport={1} numberofports=1 store=persistent & net start winnat" -f $proto, $p) -ForegroundColor Yellow
      }
    }
  }
  if (-not $warned) { Write-Host ("  {0}: {1} range(s), none covers {2}" -f $proto.ToUpper(), $ranges.Count, ($ports -join ', ')) }
}

Write-Host 'Default route and its adapter (lab.ini [front] bind_ip = auto picks this address):'
$route = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -AddressFamily IPv4 | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
if ($route) {
  $ip = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 | Select-Object -First 1
  $dns = Get-DnsClientServerAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses
  Write-Host ("  interface {0} ({1}): {2}, DNS {3}" -f $route.InterfaceIndex, $route.InterfaceAlias, $ip.IPAddress, ($(if ($dns) { $dns -join ', ' } else { 'none — the responder would forward to 1.1.1.1' })))
} else { Write-Host '  no IPv4 default route — set lab.ini [front] bind_ip by hand' -ForegroundColor Yellow }
