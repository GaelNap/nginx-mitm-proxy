/**
 * The Lab setup dialog (PLAN.md §4.4, Appendix A.7), opened by the Info chip
 * of the panel in comXplorer's AboutDialog frame: Install (versions with
 * their winget / zip lines), Ports (the GET /state hints, live), Start (the
 * launchers and the two node commands), Check the front (the s_client and
 * curl one-liners of A.7, rendered with the lab's own addresses) and
 * Wireshark (the three filters), every command with a CopyButton.
 */
import { useEffect, useState } from 'react';
import { Info, X, Package, Network, Play, ShieldCheck, Activity } from 'lucide-react';
import { CopyButton } from './CopyButton';
import { proxyBridgeCommand, type ProxyBridge } from '../live/useProxyBridge';
import { wiresharkFilters } from '../utils/wiresharkFilters';
import { LAB_DEFAULTS, frontChecks, portChecks } from '../utils/labSetup';

type SectionId = 'install' | 'ports' | 'start' | 'front' | 'wireshark';

const SECTIONS: { id: SectionId; label: string; icon: typeof Info }[] = [
  { id: 'install', label: 'Install', icon: Package },
  { id: 'ports', label: 'Ports', icon: Network },
  { id: 'start', label: 'Start', icon: Play },
  { id: 'front', label: 'Check the front', icon: ShieldCheck },
  { id: 'wireshark', label: 'Wireshark', icon: Activity },
];

/** The install table of the README (PLAN §7 M0): what, which version, where from. */
const INSTALL: { what: string; version: string; how: string }[] = [
  { what: 'nginx', version: '1.31.7 mainline (Windows zip, OpenSSL 3.5.9)', how: 'nginx.org/en/download.html → nginx-1.31.7.zip, unpacked to C:\\esipa-lab\\nginx' },
  { what: 'mitmproxy', version: '12.2.3', how: 'winget install mitmproxy.mitmproxy   (or the installer from mitmproxy.org)' },
  { what: 'OpenSSL', version: '3.5.9 LTS', how: 'FireDaemon OpenSSL 3.5.9 or Shining Light Win64 — winget has no 3.5.9 manifest (PLAN §4.8)' },
  { what: 'Wireshark', version: '4.6.x + Npcap', how: 'wireshark.org — leave "Legacy loopback support" unticked' },
  { what: 'Node', version: '26 LTS or 24 LTS (≥ 22.12)', how: 'winget install OpenJS.NodeJS.LTS' },
  { what: 'PowerShell', version: '7.x', how: 'winget install Microsoft.PowerShell   (make-test-pki.ps1, the port and DNS checks)' },
];

function Command({ text, note }: { text: string; note?: string }) {
  return (
    <div className="bg-[#0b0e17] rounded-lg border border-[#252a3a]">
      {note && <div className="px-2.5 pt-1.5 text-[11px] text-[#6b7290]">{note}</div>}
      <div className="flex items-start gap-2 px-2.5 py-1.5">
        <pre className="flex-1 min-w-0 text-[11px] font-mono text-[#c8ccd8] whitespace-pre-wrap break-all">{text}</pre>
        <CopyButton text={text} />
      </div>
    </div>
  );
}

export function LabSetupDialog({ bridge, onClose }: { bridge: ProxyBridge; onClose: () => void }) {
  const [section, setSection] = useState<SectionId>('install');
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  const s = bridge.snapshot;
  const lab = s?.lab ?? LAB_DEFAULTS;
  const live = !!s?.lab;
  const hints = [...(s?.hints ?? []), ...(s?.nginx.hints ?? []), ...(s?.mitm.hints ?? []), ...(s?.dns.hints ?? [])].filter((h, i, all) => all.findIndex(o => o.text === h.text) === i);
  const filters = wiresharkFilters(lab, bridge.flows, s?.session.dir ?? null);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="Lab setup" onClick={e => e.stopPropagation()} className="w-full max-w-3xl max-h-[85vh] flex flex-col bg-[#12151f] border border-[#252a3a] rounded-2xl shadow-2xl shadow-black/50">
        <div className="flex items-center gap-3 p-5 border-b border-[#1e2230]">
          <div className="w-10 h-10 rounded-xl bg-[#3b82f6]/10 flex items-center justify-center shrink-0">
            <Info className="w-5 h-5 text-[#3b82f6]" />
          </div>
          <div className="min-w-0 flex-1">
            <h2 className="text-base font-bold text-[#e4e6ed] tracking-tight">Lab setup</h2>
            <p className="text-[11px] text-[#6b7290] truncate">{live ? `lab.ini ${s?.labIni ?? ''} · ${lab.fqdn} on ${lab.bindIp}:${lab.httpsPort} · chain ${lab.chain} · ${lab.curve}` : 'bridge off — the defaults of lab.ini are shown'}</p>
          </div>
          <button onClick={onClose} title="Close" className="p-1.5 rounded-lg text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#1a1f2e] transition-colors">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex items-center gap-1 px-5 pt-3 border-b border-[#1e2230]">
          {SECTIONS.map(sec => {
            const Icon = sec.icon;
            const active = section === sec.id;
            return (
              <button key={sec.id} onClick={() => setSection(sec.id)} className={`flex items-center gap-2 px-3 py-2 text-xs font-medium rounded-t-lg border-b-2 transition-colors ${active ? 'text-[#e4e6ed] border-[#3b82f6] bg-[#161a26]' : 'text-[#6b7290] border-transparent hover:text-[#c0c4d4] hover:bg-[#10131d]'}`}>
                <Icon className={`w-3.5 h-3.5 ${active ? 'text-[#3b82f6]' : ''}`} />
                {sec.label}
              </button>
            );
          })}
        </div>

        <div className="p-5 overflow-y-auto space-y-3 text-sm text-[#8b92a8] leading-relaxed">
          {section === 'install' && (
            <>
              <p>What runs on the lab PC, which version, where it comes from (PLAN §7 M0; the README has the long form).</p>
              <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden text-xs">
                <div className="grid grid-cols-[110px_minmax(0,1fr)_minmax(0,1.4fr)] bg-[#161a26] text-[#6b7290]">
                  <div className="px-3 py-2 font-semibold uppercase tracking-wider">What</div>
                  <div className="px-3 py-2 font-semibold uppercase tracking-wider">Version</div>
                  <div className="px-3 py-2 font-semibold uppercase tracking-wider">Where from</div>
                </div>
                {INSTALL.map(r => (
                  <div key={r.what} className="grid grid-cols-[110px_minmax(0,1fr)_minmax(0,1.4fr)] border-t border-[#171b27]">
                    <div className="px-3 py-1.5 text-[#e4e6ed] font-medium">{r.what}</div>
                    <div className="px-3 py-1.5 text-[#c8ccd8]">{r.version}</div>
                    <div className="px-3 py-1.5 font-mono text-[11px] text-[#8b92a8] break-all">{r.how}</div>
                  </div>
                ))}
              </div>
              <Command note="The test PKI (CI root, sub-CA, eIM TLS leaf with SAN + registeredID, the chain file) — keeps existing keys" text={`cd ${lab.repoRoot}\npki\\make-test-pki.bat -Fqdn ${lab.fqdn} -EimId ${lab.eimId}`} />
              <Command note="The page" text={`cd ${lab.repoRoot}\nnpm install\nnpm run dev`} />
            </>
          )}
          {section === 'ports' && (
            <>
              <p>{live ? `The bridge's own port check (GET /state hints), refreshed live:` : 'Start the bridge to see its live port check; the commands below do it by hand.'}</p>
              {live && (hints.length === 0 ? <p className="text-xs text-[#4ade80]">No conflict: TCP {lab.httpsPort}, {lab.mitmListen}, UDP {lab.dnsPort} and the bridge ports are free or ours.</p> : (
                <div className="space-y-1">{hints.map(h => <p key={h.text} className={`text-xs ${h.tone === 'ko' ? 'text-[#f87171]' : 'text-[#fbbf24]'}`}>{h.proto.toUpperCase()} {h.port}: {h.text}</p>)}</div>
              ))}
              {portChecks(lab).map(c => <Command key={c.note} note={c.note} text={c.text} />)}
            </>
          )}
          {section === 'start' && (
            <>
              <p>Everything is started from the page once the bridge runs; these are the launchers and what they run.</p>
              <Command note="The proxy bridge (nginx, mitmdump, the DNS responder, the session folder) — double-click, or from a terminal" text={`${lab.repoRoot}\\local-bridge\\start-proxy-bridge.bat`} />
              <Command note="The same bridge from a terminal (this page's origin is let in; a foreign origin asks y/N)" text={proxyBridgeCommand()} />
              <Command note="The CAT bridge (M3) — the eUICC side" text={`${lab.repoRoot}\\local-bridge\\start-cat-bridge.bat\nnode local-bridge/cat-bridge.mjs`} />
              <Command note="Without the bridge (the M0 manual path): nginx -t, nginx, mitmdump with the key log" text={`${lab.repoRoot}\\local-bridge\\start-proxy.bat\n${lab.repoRoot}\\local-bridge\\stop-proxy.bat`} />
              <Command note="The eIM stub on 8443 while the real eIM is out of reach (lab.ini [eim] upstream = https://127.0.0.1:8443)" text="node tools/eim-stub.mjs --port 8443" />
              <Command note="The port check by hand" text={`${lab.repoRoot}\\tools\\check-ports.bat`} />
            </>
          )}
          {section === 'front' && (
            <>
              <p>The s_client and curl lines of Appendix A.7 with this lab's addresses. Run them on the PC against the running front.</p>
              {frontChecks(lab).map(c => <Command key={c.note} note={c.note} text={c.text} />)}
            </>
          )}
          {section === 'wireshark' && (
            <>
              <p>Three captures per session (PLAN §4.9). The profile <span className="font-mono text-[11px] text-[#c8ccd8]">wireshark/esipa-lab-profile/</span> ships these filters and the colouring rules — copy it to <span className="font-mono text-[11px] text-[#c8ccd8]">%APPDATA%\Wireshark\profiles\esipa-lab\</span>.</p>
              {filters.map(f => <Command key={f.note} note={f.note} text={f.text} />)}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
