/**
 * The right-hand panel (PLAN.md §4.4): the brand, the two live sources with
 * their status boxes in the pcsc vocabulary — Start the proxy (blue, red
 * while up) and Connect the eUICC… (teal, M3) —, Load session…, the export
 * chips and the Info chip. comXplorer's ActionPanel.tsx is the model: same
 * widths, buttons, result cards and wording.
 */
import { useState } from 'react';
import { Network, Square, Play, CreditCard, FolderOpen, Download, Info, X, CheckCircle2, AlertCircle, Camera, Loader2, Unplug } from 'lucide-react';
import { describeProxyState, proxyBridgeCommand, BridgeCallError, type ProxyBridge } from '../live/useProxyBridge';
import { describeCatState, catBridgeCommand, type CatBridge } from '../live/useCatBridge';
import { CopyButton } from './CopyButton';
import type { ExportDestination } from '../types';

export interface ExportOutcome {
  what: string;
  destination: ExportDestination | null;
  error?: string;
}

interface ActionPanelProps {
  bridge: ProxyBridge;
  /** '' live; the loaded session's label otherwise. */
  sessionLabel: string;
  /** Opens the session picker (Load session…). */
  onLoadSession: () => void;
  onCloseSession: () => void;
  /** The exports of PLAN §4.4; each resolves to where it wrote (null = cancelled). */
  onExportFlows: () => Promise<ExportOutcome | null>;
  onExportEsipa: () => Promise<ExportOutcome | null>;
  onExportTable: () => Promise<ExportOutcome | null>;
  onScreenshot: () => Promise<ExportOutcome | null>;
  onExportApdu: () => Promise<ExportOutcome | null>;
  onExportTlsDns: () => Promise<ExportOutcome | null>;
  hasFlows: boolean;
  hasApdus: boolean;
  /** The eUICC side (M3): the CAT bridge and the reader picker. */
  cat: CatBridge;
  onConnectEuicc: () => void;
  /** Opens the Lab setup dialog (M2) — undefined hides the chip. */
  onInfo?: () => void;
}

/** One export result, dismissable with its own close button. */
function ResultCard({ title, tone, onClose, children }: { title: string; tone: 'success' | 'warning'; onClose: () => void; children: React.ReactNode }) {
  const isSuccess = tone === 'success';
  const Icon = isSuccess ? CheckCircle2 : AlertCircle;
  return (
    <div className={`relative p-3.5 rounded-xl border ${isSuccess ? 'bg-[#0d2818] border-[#1a4028]' : 'bg-[#281d0d] border-[#40300a]'}`}>
      <button onClick={onClose} title="Dismiss" className={`absolute top-2 right-2 p-1 rounded-sm transition-colors ${isSuccess ? 'text-[#4ade80]/60 hover:text-[#4ade80] hover:bg-[#134029]' : 'text-[#fbbf24]/60 hover:text-[#fbbf24] hover:bg-[#3d2c0c]'}`}>
        <X className="w-3.5 h-3.5" />
      </button>
      <div className="flex items-center gap-2 mb-1.5">
        <Icon className={`w-4 h-4 ${isSuccess ? 'text-[#4ade80]' : 'text-[#fbbf24]'}`} />
        <span className={`text-xs font-semibold ${isSuccess ? 'text-[#4ade80]' : 'text-[#fbbf24]'}`}>{title}</span>
      </div>
      {children}
    </div>
  );
}

function SavedTo({ label, destination }: { label: string; destination: ExportDestination | null }) {
  if (!destination) return <p className="text-xs text-[#fcd34d] pl-6">{label}: save cancelled — nothing written.</p>;
  if (destination.kind === 'folder') return <p className="text-xs text-[#6ee7b7] pl-6 break-all">{label}: saved in {destination.folderName}/{destination.fileName}</p>;
  if (destination.kind === 'picker') return <p className="text-xs text-[#6ee7b7] pl-6 break-all">{label}: saved as {destination.fileName}</p>;
  return <p className="text-xs text-[#fcd34d] pl-6 break-all">{label}: {destination.fileName} sent to your browser downloads — this browser cannot write into a chosen folder.</p>;
}

const SECONDARY = 'flex items-center justify-center gap-2.5 w-full py-2 px-4 bg-[#1a1f2e] hover:bg-[#222838] text-[#c0c4d4] font-medium rounded-xl border border-[#252a3a] transition-all duration-200 active:scale-[0.97] disabled:opacity-40 disabled:cursor-not-allowed disabled:active:scale-100';

export function ActionPanel({ bridge, sessionLabel, onLoadSession, onCloseSession, onExportFlows, onExportEsipa, onExportTable, onExportApdu, onExportTlsDns, onScreenshot, hasFlows, hasApdus, cat, onConnectEuicc, onInfo }: ActionPanelProps) {
  const catStatus = describeCatState(cat);
  const catDown = cat.bridgeStatus === 'unreachable' || cat.bridgeStatus === 'refused';
  const catCommand = catBridgeCommand(cat.refusal?.origin);
  const euiccConnected = !!cat.snapshot?.session;
  const [results, setResults] = useState<ExportOutcome[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [switching, setSwitching] = useState(false);
  /** Why the last Start / Stop failed: the nginx -t output, the consistency lines, the mitmdump error. */
  const [labError, setLabError] = useState<{ title: string; text: string } | null>(null);
  const offline = sessionLabel !== '';
  const status = offline ? { text: `offline — session ${sessionLabel}`, tone: 'ok' as const } : describeProxyState(bridge);
  const nginxState = bridge.snapshot?.nginx.state ?? 'off';
  const mitmState = bridge.snapshot?.mitm.state ?? 'off';
  const proxyUp = !offline && (nginxState === 'running' || nginxState === 'starting' || mitmState === 'running' || mitmState === 'starting');
  const starting = nginxState === 'starting' || mitmState === 'starting';

  /** POST /start or /stop (PLAN §4.3): nginx -t output, consistency lines and mitmdump errors land in a card. */
  const toggleProxy = async () => {
    setSwitching(true);
    setLabError(null);
    try {
      if (proxyUp) {
        await bridge.post('/stop');
      } else {
        const r = await bridge.post<{ ok: boolean; nginx: { ok: boolean; output: string }; mitm: { ok: boolean; output: string }; hints?: { text: string }[] }>('/start');
        if (!r.ok) setLabError({ title: !r.nginx.ok ? 'nginx did not start' : 'mitmdump did not start', text: [!r.nginx.ok ? r.nginx.output : r.mitm.output, ...(r.hints ?? []).map(h => h.text)].filter(Boolean).join('\n') });
      }
    } catch (err) {
      const code = err instanceof BridgeCallError ? err.code : 'BRIDGE_ERROR';
      const title = code === 'NGINX_TEST' ? 'nginx -t failed' : code === 'CONSISTENCY' ? 'lab.ini and network.ini disagree' : code === 'LAB_INI' ? 'lab.ini cannot be rendered' : 'The proxy could not be started';
      setLabError({ title, text: err instanceof Error ? err.message : String(err) });
    } finally {
      setSwitching(false);
    }
  };
  const bridgeDown = bridge.bridgeStatus === 'unreachable' || bridge.bridgeStatus === 'refused';
  const command = proxyBridgeCommand(bridge.refusal?.origin);

  const run = async (what: string, fn: () => Promise<ExportOutcome | null>) => {
    setBusy(what);
    try {
      const outcome = await fn();
      if (outcome) setResults(prev => [outcome, ...prev.filter(r => r.what !== outcome.what)]);
    } finally {
      setBusy(null);
    }
  };

  const dot = (tone: 'ok' | 'wait' | 'ko') => (tone === 'ok' ? 'bg-[#4ade80]' : tone === 'wait' ? 'bg-[#fbbf24] animate-pulse' : 'bg-[#f87171]');
  const box = (tone: 'ok' | 'wait' | 'ko') => (tone === 'ok' ? 'bg-[#0d2818] border-[#1a4028]' : tone === 'wait' ? 'bg-[#281d0d] border-[#40300a]' : 'bg-[#2a0f12] border-[#452023]');

  return (
    <div className="w-80 shrink-0 bg-[#12151f] border-l border-[#1e2230] flex flex-col overflow-y-auto">
      <div className="p-6 border-b border-[#1e2230]">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-[#3b82f6]/10 flex items-center justify-center">
            <Network className="w-5 h-5 text-[#3b82f6]" />
          </div>
          <div>
            <h1 className="text-base font-bold text-[#e4e6ed] tracking-tight">esipaXplorer</h1>
            <p className="text-xs text-[#4a5068]">ESipa proxy · DNS · terminal emulator</p>
          </div>
        </div>
      </div>

      <div className="p-4 flex flex-col gap-3 mt-5">
        {/* Start the proxy — blue, red while up: POST /start brings nginx, mitmdump and the DNS responder up in order (PLAN §4.3). */}
        <button
          onClick={() => void toggleProxy()}
          disabled={offline || bridgeDown || bridge.bridgeOutdated || !bridge.snapshot || switching}
          title={offline ? 'Close the loaded session first' : proxyUp ? 'Stop nginx and mitmdump (the session folder is kept)' : 'Consistency check, lab.conf from lab.ini, nginx -t, a new session folder, mitmdump, nginx'}
          className={`flex items-center justify-center gap-2.5 w-full py-2 px-4 font-medium rounded-xl transition-all duration-200 active:scale-[0.97] disabled:opacity-40 disabled:cursor-not-allowed disabled:active:scale-100 text-white shadow-lg ${proxyUp ? 'bg-[#dc2626] hover:bg-[#b91c1c] shadow-[#dc2626]/20' : 'bg-[#3b82f6] hover:bg-[#2563eb] shadow-[#3b82f6]/20'}`}
        >
          {switching || starting ? <Loader2 className="w-[18px] h-[18px] animate-spin" /> : proxyUp ? <Square className="w-[18px] h-[18px]" /> : <Play className="w-[18px] h-[18px]" />}
          {proxyUp ? 'Stop the proxy' : 'Start the proxy'}
        </button>
        {labError && (
          <ResultCard title={labError.title} tone="warning" onClose={() => setLabError(null)}>
            <pre className="text-[11px] font-mono text-[#fcd34d] whitespace-pre-wrap break-all pl-6 max-h-60 overflow-auto">{labError.text}</pre>
          </ResultCard>
        )}
        <div className={`p-3 rounded-xl border text-xs space-y-1.5 ${box(status.tone)}`}>
          <p className="flex items-center gap-1.5 min-w-0">
            <span className={`inline-block w-2 h-2 rounded-full shrink-0 ${dot(status.tone)}`} />
            <span className="text-[#c0c4d4] truncate" title={status.text}>{status.text}</span>
          </p>
          {!offline && bridge.snapshot?.session.dir && <p className="text-[#6b7290] truncate" title={bridge.snapshot.session.dir}>session {bridge.snapshot.session.dir.split('/').pop()}</p>}
          {!offline && bridge.snapshot?.hints?.map(h => (
            <p key={h.text} className={h.tone === 'ko' ? 'text-[#f87171]' : 'text-[#fbbf24]'}>{h.text}</p>
          ))}
          {!offline && bridge.snapshot?.consistency.map(c => (
            <p key={c.text} className={c.tone === 'ko' ? 'text-[#f87171]' : c.tone === 'warn' ? 'text-[#fbbf24]' : 'text-[#6b7290]'}>{c.text}</p>
          ))}
          {!offline && bridge.bridgeOutdated && <p className="text-[#f87171]">Restart the proxy bridge (older than this page) — close its window and start it again (start-proxy-bridge.bat)</p>}
          {!offline && bridge.unknownEvents > 0 && <p className="text-[#fbbf24]">{bridge.unknownEvents} event(s) of an unknown kind were ignored — update the page</p>}
        </div>
        {!offline && bridgeDown && (
          <div className="p-3 rounded-xl border border-[#252a3a] bg-[#161a26] text-xs text-[#8b92a8] space-y-2">
            {bridge.bridgeStatus === 'refused' && bridge.refusal ? (
              <p>The proxy bridge refuses this page ({bridge.refusal.origin}) — {bridge.refusal.prompt === 'asking' ? 'type y in its window to allow it, or start it with the command below.' : bridge.refusal.prompt === 'declined' ? 'it was refused in the bridge window; restart it with the command below.' : bridge.refusal.prompt === 'no-origin' ? 'this page has no origin (a file opened from disk?): serve esipaXplorer from a web server.' : 'start it with the command below to allow it.'}</p>
            ) : (
              <p>The proxy bridge is not running — A browser cannot start nginx, mitmproxy or a DNS server by itself. Start the small local bridge on this computer — the lab appears here as soon as it answers on {bridge.bridgeUrl}.</p>
            )}
            <div className="flex items-center gap-2 bg-[#0b0e17] rounded-lg border border-[#252a3a] px-2.5 py-1.5 font-mono text-[11px] text-[#c8ccd8]">
              <span className="min-w-0 break-all">{command}</span>
              <CopyButton text={command} />
            </div>
            <p className="text-[#4a5068]">the view reconnects by itself.</p>
          </div>
        )}

        {/* Connect the eUICC… — teal, the PC/SC reader source (PLAN §4.4, §4.7): the picker, then exclusive connect and TERMINAL PROFILE */}
        <button
          onClick={euiccConnected ? () => void cat.release() : onConnectEuicc}
          disabled={offline || cat.busy || cat.bridgeOutdated}
          title={offline ? 'Close the loaded session first' : euiccConnected ? 'Stop the emulator, close every channel and release the reader' : 'Pick the PC/SC reader holding the eUICC — the terminal profile is sent by itself'}
          className={`flex items-center justify-center gap-2.5 w-full py-2 px-4 font-medium rounded-xl transition-all duration-200 active:scale-[0.97] text-white shadow-lg disabled:opacity-40 disabled:cursor-not-allowed disabled:active:scale-100 ${euiccConnected ? 'bg-[#dc2626] hover:bg-[#b91c1c] shadow-[#dc2626]/20' : 'bg-[#0d9488] hover:bg-[#0f766e] shadow-[#0d9488]/20'}`}
        >
          {cat.busy ? <Loader2 className="w-[18px] h-[18px] animate-spin" /> : euiccConnected ? <Unplug className="w-[18px] h-[18px]" /> : <CreditCard className="w-[18px] h-[18px]" />}
          {euiccConnected ? 'Release the eUICC' : 'Connect the eUICC…'}
        </button>
        {!offline && (cat.engaged || euiccConnected) && (
          <div className={`p-3 rounded-xl border text-xs space-y-1.5 ${box(catStatus.tone)}`}>
            <p className="flex items-center gap-1.5 min-w-0">
              <span className={`inline-block w-2 h-2 rounded-full shrink-0 ${dot(catStatus.tone)}`} />
              <span className="text-[#c0c4d4] truncate" title={catStatus.text}>{catStatus.text}</span>
            </p>
            {cat.snapshot?.session && <p className="text-[#6b7290] truncate" title={cat.snapshot.session.atr}>{cat.snapshot.session.protocol} · ATR {cat.snapshot.session.atr}</p>}
            {cat.snapshot?.helper === 'failed' && cat.snapshot.helperError && <pre className="text-[11px] font-mono text-[#f87171] whitespace-pre-wrap break-all max-h-40 overflow-auto">{cat.snapshot.helperError}</pre>}
            {cat.snapshot?.emulator?.notFaithful && <p className="text-[#fbbf24]">not faithful — a policy, the reference profile or force polling is on (Network tab)</p>}
            {cat.bridgeOutdated && <p className="text-[#f87171]">Restart the CAT bridge (older than this page) — close its window and start it again (start-cat-bridge.bat)</p>}
            {cat.unknownEvents > 0 && <p className="text-[#fbbf24]">{cat.unknownEvents} event(s) of an unknown kind were ignored — update the page</p>}
            {cat.snapshot?.sessionDir && <p className="text-[#6b7290] truncate" title={cat.snapshot.sessionDir}>apdus.jsonl in {cat.snapshot.sessionDir.split('/').pop()}</p>}
          </div>
        )}
        {!offline && cat.engaged && catDown && (
          <div className="p-3 rounded-xl border border-[#252a3a] bg-[#161a26] text-xs text-[#8b92a8] space-y-2">
            {cat.bridgeStatus === 'refused' && cat.refusal ? (
              <p>The CAT bridge refuses this page ({cat.refusal.origin}) — {cat.refusal.prompt === 'asking' ? 'type y in its window to allow it, or start it with the command below.' : cat.refusal.prompt === 'declined' ? 'it was refused in the bridge window; restart it with the command below.' : cat.refusal.prompt === 'no-origin' ? 'this page has no origin (a file opened from disk?): serve esipaXplorer from a web server.' : 'start it with the command below to allow it.'}</p>
            ) : (
              <p>The CAT bridge is not running — A browser cannot reach smart card readers by itself. Start the small local bridge on this computer — the readers appear here as soon as it answers on {cat.bridgeUrl}.</p>
            )}
            <div className="flex items-center gap-2 bg-[#0b0e17] rounded-lg border border-[#252a3a] px-2.5 py-1.5 font-mono text-[11px] text-[#c8ccd8]">
              <span className="min-w-0 break-all">{catCommand}</span>
              <CopyButton text={catCommand} />
            </div>
            <p className="text-[#4a5068]">On Windows you can also double-click local-bridge\\start-cat-bridge.bat — the view reconnects by itself.</p>
          </div>
        )}

        {offline ? (
          <button onClick={onCloseSession} className={SECONDARY} title="Return to the live view">
            <X className="w-[18px] h-[18px]" />
            Close session
          </button>
        ) : (
          <button onClick={onLoadSession} className={SECONDARY} title="Replay a session folder (flows.jsonl) of a past run, without the proxy">
            <FolderOpen className="w-[18px] h-[18px]" />
            Load session…
          </button>
        )}

        <div className="pt-1">
          <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1.5">Export files</p>
          <div className="flex flex-wrap gap-1.5">
            {[
              { what: '_Flows.jsonl', fn: onExportFlows, title: 'The records of the session as the addon wrote them, one JSON line per message' },
              { what: '_ESipa.txt', fn: onExportEsipa, title: 'Every payload in ASN.1 value notation, with a header line per exchange' },
              { what: '_Table.txt', fn: onExportTable, title: 'One line per exchange: time, server, function, HTTP code, sizes' },
              { what: '_APDU.pcapng', fn: onExportApdu, title: 'The emulator\'s APDUs as GSMTAP frames — the capture Wireshark opens as GSM SIM', apdu: true },
              { what: '_TLS_DNS.pcapng', fn: onExportTlsDns, title: 'The BIP channels as TCP and UDP frames with the real endpoints (the emulator\'s local ports, nginx, the lab responder)', apdu: true },
            ].map(e => (
              <button key={e.what} onClick={() => void run(e.what, e.fn)} disabled={(e.apdu ? !hasApdus : !hasFlows) || busy !== null} title={e.title} className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4] disabled:opacity-40 disabled:cursor-not-allowed">
                <Download className="w-3 h-3" />
                {e.what}
              </button>
            ))}
            <button onClick={() => void run('_overview.png', onScreenshot)} disabled={!hasFlows || busy !== null} title="The ESipa exchanges tab, scrolled-away lines included, as a PNG" className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4] disabled:opacity-40 disabled:cursor-not-allowed">
              <Camera className="w-3 h-3" />
              _overview.png
            </button>
          </div>
        </div>

        {results.length > 0 && (
          <div className="space-y-2">
            {results.map(r => (
              <ResultCard key={r.what} title={r.what} tone={r.destination ? 'success' : 'warning'} onClose={() => setResults(prev => prev.filter(x => x.what !== r.what))}>
                {r.error ? <p className="text-xs text-[#fcd34d] pl-6">{r.error}</p> : <SavedTo label={r.what.replace(/^_/, '')} destination={r.destination} />}
              </ResultCard>
            ))}
          </div>
        )}
      </div>

      <div className="mt-auto p-4 flex items-center gap-2 text-[11px] text-[#4a5068]">
        <span>bridge v{bridge.snapshot?.version ?? '—'}</span>
        {onInfo && (
          <button onClick={onInfo} className="ml-auto flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4] transition-colors" title="Install list, start commands, port checks, the s_client and curl one-liners">
            <Info className="w-3.5 h-3.5" />
            Lab setup
          </button>
        )}
      </div>
    </div>
  );
}
