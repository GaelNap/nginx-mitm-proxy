/**
 * The Lab setup dialog's content (PLAN.md §4.4, Appendix A.7): the defaults
 * of lab.ini when the bridge is off, and the one-liners rendered with the
 * lab's own addresses, names and paths.
 */
import type { LabInfo } from '../live/useProxyBridge';

/** The defaults when the bridge is off: the values of lab.ini §6. */
export const LAB_DEFAULTS: LabInfo = {
  bindIp: '192.168.1.10', httpsPort: 443, fqdn: 'eim.test.example', eimId: 'eim.test.example', upstream: 'https://eim.test.example:443', adminProtocol: 'gsma/rsp/v1.3.0',
  pkiDir: 'C:/esipa-lab/nginx-mitm-proxy/pki', chain: 'leaf', curve: 'prime256v1', tls13: false, keepaliveS: 600, mitmListen: '127.0.0.1:8080', dnsPort: 53,
  nginxPrefix: 'C:/esipa-lab/nginx', nginxConf: 'C:/esipa-lab/nginx-mitm-proxy/nginx/conf/nginx.conf', repoRoot: 'C:/esipa-lab/nginx-mitm-proxy', sessionsDir: 'C:/esipa-lab/nginx-mitm-proxy/sessions',
  servedChainFile: null, servedChainB64: [], ciRootFile: 'C:/esipa-lab/nginx-mitm-proxy/pki/ci-root.pem', ciRootB64: [], trustedCa: 'C:/esipa-lab/nginx-mitm-proxy/pki/ci-root.pem',
};

/** The A.7 one-liners, rendered with the lab's own values. */
export function frontChecks(lab: LabInfo): { note: string; text: string }[] {
  const ca = `${lab.pkiDir}/ci-root.pem`;
  const sub = `${lab.pkiDir}/eim-subca.pem`;
  const common = `-servername ${lab.fqdn} -verify_hostname ${lab.fqdn}`;
  const pc = `-p ${lab.nginxPrefix} -c ${lab.nginxConf}`;
  return [
    { note: 'TLS 1.2, the one suite and curve the eUICC uses, anchor = the CI (Verify return code: 0 (ok) expected)', text: `openssl s_client -connect 127.0.0.1:${lab.httpsPort} ${common} -CAfile ${ca} -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -curves ${lab.curve.split(':')[0]} -verify_return_error` },
    { note: 'TLS 1.3 — only with [front] tls13 = on; no "Post-Handshake New Session Ticket arrived" line may appear', text: `openssl s_client -connect 127.0.0.1:${lab.httpsPort} ${common} -CAfile ${ca} -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -groups P-256 -verify_return_error` },
    { note: 'One GetEimPackageRequest through nginx and mitmproxy to the eIM (getEimPackageRequest.der from the ASN.1 tab)', text: `curl.exe -v --resolve ${lab.fqdn}:${lab.httpsPort}:127.0.0.1 --cacert ${ca} --tlsv1.2 --tls-max 1.2 -H "Content-Type: application/x-gsma-rsp-asn1" -H "X-Admin-Protocol: ${lab.adminProtocol}" -H "User-Agent: gsma-rsp-ipae" --data-binary @getEimPackageRequest.der https://${lab.fqdn}${lab.httpsPort === 443 ? '' : `:${lab.httpsPort}`}/gsma/rsp2/asn1 --output response.der` },
    { note: 'Anchor = the sub-CA (trustedCertificateTls = eim-subca)', text: `openssl s_client -connect 127.0.0.1:${lab.httpsPort} ${common} -CAfile ${sub} -partial_chain -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -curves ${lab.curve.split(':')[0]} -verify_return_error` },
    { note: 'The chain files themselves, without nginx', text: `openssl verify -CAfile ${sub} -partial_chain -purpose sslserver -verify_hostname ${lab.fqdn} ${lab.pkiDir}/eim-tls-subca.pem\nopenssl verify -CAfile ${lab.pkiDir}/eim-tls.pem -partial_chain -purpose sslserver -verify_hostname ${lab.fqdn} ${lab.pkiDir}/eim-tls.pem` },
    { note: 'nginx by hand: test, effective configuration, stop, reload — always the same -p / -c pair', text: `nginx -t ${pc}\nnginx -T ${pc}\nnginx -s stop ${pc}\nnginx -s reload ${pc}` },
    { note: 'The synthetic IPAe of §8 (DNS → TLS 1.2 → POST → HandleNotification 204)', text: `node tools/fake-ipae.mjs --dns ${lab.bindIp}:${lab.dnsPort} --fqdn ${lab.fqdn}` },
  ];
}

export function portChecks(lab: LabInfo): { note: string; text: string }[] {
  const bridgePorts = '8734,8735';
  return [
    { note: 'Who listens on the lab ports (PID → tasklist)', text: `Get-NetTCPConnection -State Listen -LocalPort ${lab.httpsPort},${lab.mitmListen.split(':').pop()},${bridgePorts} | Select-Object LocalAddress,LocalPort,OwningProcess\nGet-NetUDPEndpoint -LocalPort ${lab.dnsPort} | Select-Object LocalAddress,OwningProcess\ntasklist /svc /fi "PID eq <pid>"` },
    { note: 'The excluded port ranges (Hyper-V / WSL reservations)', text: 'netsh interface ipv4 show excludedportrange protocol=tcp\nnetsh interface ipv4 show excludedportrange protocol=udp' },
    { note: 'The DNS server of the interface that owns bind_ip (what [dns] upstream = auto resolves to)', text: `$if = (Get-NetIPAddress -IPAddress ${lab.bindIp} -AddressFamily IPv4).InterfaceIndex; Get-DnsClientServerAddress -InterfaceIndex $if -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses` },
    { note: 'The responder, from this PC (§4.6 acceptance: 192.168.1.10 with TTL 60; AAAA → no record; TCP)', text: `nslookup ${lab.fqdn} ${lab.bindIp}\nResolve-DnsName ${lab.fqdn} -Server ${lab.bindIp} -Type AAAA\nResolve-DnsName ${lab.fqdn} -Server ${lab.bindIp} -TcpOnly` },
    { note: 'Firewall, only when the emulator or a second PC is elsewhere on the LAN (elevated PowerShell, A.8)', text: `New-NetFirewallRule -DisplayName "eSIM lab DNS"   -Direction Inbound -Protocol UDP -LocalPort ${lab.dnsPort}  -RemoteAddress LocalSubnet -Profile Private -Action Allow\nNew-NetFirewallRule -DisplayName "eSIM lab nginx" -Direction Inbound -Protocol TCP -LocalPort ${lab.httpsPort} -RemoteAddress LocalSubnet -Profile Private -Action Allow` },
  ];
}

