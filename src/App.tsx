/**
 * esipaXplorer — the page (PLAN.md §4.4): the ESipa plane, the IP plane and
 * the APDU plane in comXplorer's look, with its interaction vocabulary. Every
 * tab stays mounted and is toggled with flex / hidden, as in card-trace. The
 * live sources come from the proxy bridge (useProxyBridge); a loaded session
 * folder replaces them until it is closed.
 */
import { useCallback, useMemo, useRef, useState } from 'react';
import { Radio, Shield, Braces, Globe, X, FolderOpen, CreditCard, FileText } from 'lucide-react';
import { toBlob } from 'html-to-image';
import { Asn1Parser } from './components/Asn1Parser';
import { EsipaExchanges } from './components/EsipaExchanges';
import { ProxyTab } from './components/ProxyTab';
import { DnsTab } from './components/DnsTab';
import { NetworkTab } from './components/NetworkTab';
import { ApduTab } from './components/ApduTab';
import { PcscReaderPicker } from './pcsc/PcscReaderPicker';
import { useCatBridge } from './live/useCatBridge';
import { correlateDns, channelLinks } from './utils/dnsCorrelation';
import { buildTlsDnsFrames } from './utils/tlsDnsExport';
import { ActionPanel, type ExportOutcome } from './components/ActionPanel';
import { useProxyBridge, type SessionEntry } from './live/useProxyBridge';
import { buildSession, pickSession, SESSION_SIDE_FILES, type LoadedSession, type SessionTexts } from './live/sessionFolder';
import { LabSetupDialog } from './components/LabSetupDialog';
import { saveExportFile, TEXT_FILE_TYPE, PCAPNG_FILE_TYPE, buildGsmSimPacket, buildPcapng, hexStringToBytes, type TimestampedFrame } from './utils/hexExporter';
import { formatValueNotations } from './utils/asn1Notation';
import { decodeHttpBody, serverOf, serverBookOf, SERVER_LABELS } from './utils/esipaDecode';
import { exchangeResult, clockOf, hostOf, pathOf, roundTripMs, byteCountText } from './utils/flowModel';
import { useSideFile } from './utils/sideFiles';
import type { ExportDestination, ExportFileType } from './types';

type TabId = 'esipa' | 'proxy' | 'asn1' | 'dns' | 'network' | 'apdu';

/** In the order of PLAN §4.4. */
const TABS: { id: TabId; label: string; icon: typeof Radio }[] = [
  { id: 'esipa', label: 'ESipa exchanges', icon: Radio },
  { id: 'proxy', label: 'Proxy', icon: Shield },
  { id: 'asn1', label: 'ASN.1 parser', icon: Braces },
  { id: 'dns', label: 'DNS', icon: Globe },
  { id: 'network', label: 'Network', icon: CreditCard },
  { id: 'apdu', label: 'APDU exchanges', icon: FileText },
];

const JSONL_FILE_TYPE: ExportFileType = { description: 'JSON lines', mimeType: 'application/jsonl', extension: '.jsonl' };
const PNG_FILE_TYPE: ExportFileType = { description: 'PNG image', mimeType: 'image/png', extension: '.png' };

/** "20260908-161205" — stamps the exports of a live session. */
function fileStamp(date: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}${p(date.getMonth() + 1)}${p(date.getDate())}-${p(date.getHours())}${p(date.getMinutes())}${p(date.getSeconds())}`;
}

/** The bridge's sessions as a small picker, before the folder picker. */
function SessionPicker({ sessions, error, onPick, onFolder, onClose }: { sessions: SessionEntry[]; error: string; onPick: (s: SessionEntry) => void; onFolder: () => void; onClose: () => void }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="Load a session" onClick={e => e.stopPropagation()} className="w-full max-w-lg max-h-[85vh] flex flex-col bg-[#12151f] border border-[#252a3a] rounded-2xl shadow-2xl shadow-black/50">
        <div className="flex items-center gap-3 p-5 border-b border-[#1e2230]">
          <div className="w-10 h-10 rounded-xl bg-[#3b82f6]/10 flex items-center justify-center shrink-0">
            <FolderOpen className="w-5 h-5 text-[#3b82f6]" />
          </div>
          <h2 className="min-w-0 flex-1 text-base font-bold text-[#e4e6ed] tracking-tight">Load a session</h2>
          <button onClick={onClose} title="Close" className="p-1.5 rounded-lg text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#1a1f2e] transition-colors">
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto space-y-3 text-sm text-[#8b92a8]">
          {sessions.length > 0 ? (
            <div className="space-y-1">
              {sessions.map(s => (
                <button key={s.stamp} onClick={() => onPick(s)} className="w-full flex items-center gap-3 px-3 py-2 rounded-lg bg-[#161a26] border border-[#252a3a] hover:border-[#3b82f6]/40 text-left transition-colors">
                  <span className="font-mono text-[#c8ccd8]">{s.stamp}</span>
                  <span className="text-xs text-[#6b7290]">{s.flows} record(s) · {s.dns} DNS · {s.apdus} APDU · {byteCountText(s.bytes)}</span>
                  {s.current && <span className="ml-auto text-[11px] font-semibold px-2 py-0.5 rounded-md border bg-[#0d2818] text-[#4ade80] border-[#1a4028]">current</span>}
                </button>
              ))}
            </div>
          ) : (
            <p className="text-xs text-[#6b7290]">{error || 'The bridge lists no session folder yet.'}</p>
          )}
          <button onClick={onFolder} className="flex items-center justify-center gap-2.5 w-full py-2 px-4 bg-[#1a1f2e] hover:bg-[#222838] text-[#c0c4d4] font-medium rounded-xl border border-[#252a3a] transition-all">
            <FolderOpen className="w-[18px] h-[18px]" />
            Open a folder or a .jsonl…
          </button>
        </div>
      </div>
    </div>
  );
}

function App() {
  const [activeTab, setActiveTab] = useState<TabId>('esipa');
  const bridge = useProxyBridge();
  const cat = useCatBridge();
  const [session, setSession] = useState<LoadedSession | null>(null);
  const [picker, setPicker] = useState<{ sessions: SessionEntry[]; error: string } | null>(null);
  const [loadError, setLoadError] = useState('');
  const [labSetup, setLabSetup] = useState(false);
  const servers = useSideFile('servers.ini');
  const book = useMemo(() => serverBookOf(servers.text), [servers.text]);
  const esipaRef = useRef<HTMLDivElement>(null);

  const flows = session ? session.flows : bridge.flows;
  // M3b: the links between the planes — the emulator's channels by local port, the DNS-ID correlation and its banners.
  const catEvents = session ? session.catEvents : cat.events;
  const apduItems = session ? session.items : cat.items;
  const dnsEvents = session ? session.dns : bridge.dns;
  const links = useMemo(() => channelLinks(catEvents), [catEvents]);
  const catSettings = cat.snapshot?.settings;
  const expectedPlmn = catSettings ? `${catSettings.plmn.mcc}-${catSettings.plmn.mnc}` : undefined;
  const correlation = useMemo(() => correlateDns(apduItems, dnsEvents, { dnsHandedOut: catSettings?.dns ?? [bridge.snapshot?.lab?.bindIp ?? '192.168.1.10'], proxyIp: catSettings?.proxyIp ?? bridge.snapshot?.lab?.bindIp ?? '192.168.1.10', fqdn: bridge.snapshot?.lab?.fqdn ?? 'eim.test.example' }), [apduItems, dnsEvents, catSettings, bridge.snapshot?.lab]);
  const bypassNote = correlation.banners.length ? `${correlation.banners[correlation.banners.length - 1].text.split(' — ')[0]} — see the DNS tab` : undefined;
  const sessionLabel = session?.label ?? '';
  const proxyUp = !session && bridge.snapshot?.nginx.state === 'running' && bridge.snapshot?.mitm.state === 'running';
  const exportBase = session ? `session_${session.label}` : `session_${fileStamp(new Date())}`;

  /** Writes an export file: into the loaded session's folder when one is granted, through the save dialog otherwise. */
  const saveFile = useCallback(async (content: string | Uint8Array, name: string, fileType: ExportFileType): Promise<ExportDestination | null> => {
    return saveExportFile(content, name, session?.folder ?? null, null, fileType);
  }, [session]);

  const saveTabFile = useCallback((content: string, name: string, fileType: ExportFileType) => saveFile(content, name, fileType), [saveFile]);

  const openPicker = async () => {
    setLoadError('');
    try {
      const sessions = bridge.bridgeStatus === 'online' ? await bridge.listSessions() : [];
      setPicker({ sessions, error: bridge.bridgeStatus === 'online' ? '' : 'The proxy bridge is not reachable: open a folder by hand.' });
    } catch (err) {
      setPicker({ sessions: [], error: err instanceof Error ? err.message : String(err) });
    }
  };

  const loadBridgeSession = async (s: SessionEntry) => {
    setPicker(null);
    try {
      // A session folder without flows.jsonl is legitimate (the card ran, no ESipa flow passed): the other files still load.
      const flowsText = await bridge.fetchSessionFile(s.stamp, 'flows.jsonl').catch(() => '');
      const texts: SessionTexts = {};
      for (const [key, name] of Object.entries(SESSION_SIDE_FILES) as [keyof SessionTexts, string][]) texts[key] = await bridge.fetchSessionFile(s.stamp, name).catch(() => null);
      setSession(buildSession(s.stamp, flowsText, null, texts));
      setActiveTab('esipa');
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : String(err));
    }
  };

  const loadFolder = async () => {
    setPicker(null);
    try {
      const loaded = await pickSession();
      if (loaded) {
        setSession(loaded);
        setActiveTab('esipa');
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : String(err));
    }
  };

  // ---- exports (PLAN §4.4): _Flows.jsonl, _ESipa.txt (value notation), _Table.txt, _overview.png

  const records = session ? session.records : flows.flatMap(x => [x.request, x.response, x.error].filter((r): r is NonNullable<typeof r> => r !== null));

  const exportFlows = async (): Promise<ExportOutcome> => {
    const name = `${exportBase}_Flows.jsonl`;
    const text = records.map(r => JSON.stringify(r)).join('\n') + '\n';
    return { what: '_Flows.jsonl', destination: await saveFile(text, name, JSONL_FILE_TYPE) };
  };

  const exportEsipa = async (): Promise<ExportOutcome> => {
    const name = `${exportBase}_ESipa.txt`;
    const parts: string[] = [];
    for (const x of flows) {
      const server = serverOf(hostOf(x), book);
      for (const [record, direction, title] of [[x.request, 'sent', `Sent to the ${SERVER_LABELS[server]}`], [x.response, 'received', `Received from the ${SERVER_LABELS[server]}`]] as const) {
        if (!record) continue;
        let body = decodeHttpBody(record, server, direction);
        if (body?.kind === 'truncated' && bridge.bridgeStatus === 'online') {
          try {
            const bytes = await bridge.fetchBody(x.flowId, direction === 'sent' ? 'request' : 'response');
            body = decodeHttpBody({ ...record, bodyB64: btoa(String.fromCharCode(...bytes)), bodyTruncated: false }, server, direction);
          } catch {
            // left as truncated
          }
        }
        const head = `=== ${clockOf(record.tStart ?? record.ts)}  ${title}  ${record.method ?? ''} ${record.path ?? ''}  ${body?.kind === 'asn1' ? body.pdu.rootType === 'auto' ? body.pdu.name : body.pdu.rootType : record.status === 204 ? 'HTTP 204 No Content' : body?.kind ?? 'no body'}  ${record.size} byte(s)`;
        if (body?.kind === 'asn1') parts.push(`${head}\n${formatValueNotations(body.pdu.result.nodes)}`);
        else if (body?.kind === 'json' || body?.kind === 'text') parts.push(`${head}\n${body.text}`);
        else parts.push(head);
      }
    }
    return { what: '_ESipa.txt', destination: await saveFile(parts.join('\n\n') + '\n', name, TEXT_FILE_TYPE) };
  };

  const exportTable = async (): Promise<ExportOutcome> => {
    const name = `${exportBase}_Table.txt`;
    const lines = ['Begin\tEnd\tDuration ms\tServer\tHost\tPath\tSent\tReceived\tHTTP\tResult\tBytes sent\tBytes received\tFlow'];
    for (const x of flows) {
      const server = serverOf(hostOf(x), book);
      const sent = decodeHttpBody(x.request, server, 'sent');
      const received = decodeHttpBody(x.response, server, 'received');
      const nameOf = (b: ReturnType<typeof decodeHttpBody>) => (b?.kind === 'asn1' ? `${b.pdu.name}${b.pdu.detail ? ` (${b.pdu.detail})` : ''}` : b?.kind ?? '');
      lines.push([clockOf(x.request?.tStart ?? x.request?.ts), clockOf(x.response?.tEnd ?? x.response?.ts ?? x.error?.ts), roundTripMs(x) ?? '', SERVER_LABELS[server], hostOf(x), pathOf(x), nameOf(sent), nameOf(received) || (x.response?.status === 204 ? '204 No Content' : ''), x.response?.status ?? x.error?.status ?? '', exchangeResult(x).text, x.request?.size ?? '', x.response?.size ?? '', x.flowId].join('\t'));
    }
    return { what: '_Table.txt', destination: await saveFile(lines.join('\n') + '\n', name, TEXT_FILE_TYPE) };
  };

  /** _APDU.pcapng: the emulator's APDUs as GSMTAP frames, the capture card-trace already produces (PLAN §4.9). */
  const exportApdu = async (): Promise<ExportOutcome> => {
    const items = session ? session.items : cat.items;
    const frames: TimestampedFrame[] = [];
    items.forEach((item, idx) => {
      const payload = [...(item.commandHex ? hexStringToBytes(item.commandHex) : []), ...(item.responseHex ? hexStringToBytes(item.responseHex) : [])];
      if (payload.length) frames.push({ bytes: buildGsmSimPacket(payload, idx + 1), timestamp: item.timestamp, formattedTime: item.formattedTime });
    });
    if (!frames.length) return { what: '_APDU.pcapng', destination: null, error: 'no APDU to write' };
    return { what: '_APDU.pcapng', destination: await saveFile(buildPcapng(frames), `${exportBase}_APDU.pcapng`, PCAPNG_FILE_TYPE) };
  };

  /** _TLS_DNS.pcapng: the BIP plane as TCP / UDP frames with the real endpoints (the emulator's local ports, nginx, the responder). */
  const exportTlsDns = async (): Promise<ExportOutcome> => {
    const { frames, tls, dns } = buildTlsDnsFrames(apduItems, { clientIp: catSettings?.localIp ?? '192.168.1.10', dnsServerIp: catSettings?.dns[0] ?? '192.168.1.10', events: catEvents });
    if (!frames.length) return { what: '_TLS_DNS.pcapng', destination: null, error: 'no TLS record or DNS packet on the BIP channels' };
    const destination = await saveFile(buildPcapng(frames), `${exportBase}_TLS_DNS.pcapng`, PCAPNG_FILE_TYPE);
    return { what: `_TLS_DNS.pcapng`, destination: destination ? { ...destination, fileName: `${destination.fileName} (${tls} TLS record(s), ${dns} DNS packet(s))` } : null };
  };

  /** The ESipa tab, scrolled-away lines included, as a PNG (IpadOverview's pattern). */
  const screenshot = async (): Promise<ExportOutcome> => {
    const root = esipaRef.current;
    const name = `${exportBase}_overview.png`;
    if (!root) return { what: '_overview.png', destination: null, error: 'the tab is not shown' };
    setActiveTab('esipa');
    const inner = root.firstElementChild as HTMLElement | null;
    const body = inner?.querySelector<HTMLElement>('.overflow-auto');
    const styles = [root, inner, body].map(el => el?.style.cssText ?? '');
    root.style.height = 'auto';
    root.style.overflow = 'visible';
    if (inner) { inner.style.height = 'auto'; inner.style.overflow = 'visible'; }
    if (body) { body.style.flex = 'none'; body.style.overflow = 'visible'; }
    try {
      const width = Math.ceil(root.getBoundingClientRect().width);
      const height = root.scrollHeight;
      const blob = await toBlob(root, { backgroundColor: '#0b0e17', width, height, pixelRatio: Math.max(1, window.devicePixelRatio || 1), filter: el => !(el instanceof HTMLElement && el.dataset.screenshot === 'skip') });
      if (!blob) return { what: '_overview.png', destination: null, error: 'the browser could not render the page to an image' };
      const bytes = new Uint8Array(await blob.arrayBuffer());
      return { what: '_overview.png', destination: await saveFile(bytes, name, PNG_FILE_TYPE) };
    } catch (err) {
      return { what: '_overview.png', destination: null, error: err instanceof Error ? err.message : String(err) };
    } finally {
      [root, inner, body].forEach((el, i) => { if (el) el.style.cssText = styles[i]; });
    }
  };

  return (
    <div className="h-screen flex flex-col bg-[#0b0e17] text-[#e4e6ed] overflow-hidden">
      <div className="flex items-end gap-1 px-4 pt-2 bg-[#0d1019] border-b border-[#1e2230] shrink-0">
        {TABS.map(tab => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center gap-2 px-4 py-2.5 text-sm font-medium rounded-t-lg border-b-2 transition-colors ${
                isActive
                  ? 'text-[#e4e6ed] border-[#3b82f6] bg-[#12151f]'
                  : 'text-[#6b7290] border-transparent hover:text-[#c0c4d4] hover:bg-[#10131d]'
              }`}
            >
              <Icon className={`w-4 h-4 ${isActive ? 'text-[#3b82f6]' : ''}`} />
              {tab.label}
            </button>
          );
        })}
      </div>

      {session && (
        <div className="flex items-center gap-3 px-4 py-1.5 bg-[#0f1320] border-b border-[#1e2230] text-xs shrink-0">
          <FolderOpen className="w-3.5 h-3.5 text-[#3b82f6]" />
          <span className="text-[#c8ccd8] font-medium">Session {session.label}</span>
          <span className="text-[#6b7290]">
            {session.flows.length} exchange(s) · {session.dnsCount} DNS query(ies) · {session.apdus.length || session.apduCount} APDU(s){session.firstAt ? ` · ${session.firstAt} → ${session.lastAt}` : ''}
          </span>
          <button onClick={() => setSession(null)} className="ml-auto flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4] transition-colors">
            <X className="w-3.5 h-3.5" />
            Close session
          </button>
        </div>
      )}
      {loadError && (
        <div className="px-4 py-1.5 bg-[#2a0f12] border-b border-[#452023] text-xs text-[#f87171] shrink-0 flex items-center gap-2">
          <span>{loadError}</span>
          <button onClick={() => setLoadError('')} className="ml-auto"><X className="w-3.5 h-3.5" /></button>
        </div>
      )}

      <div className="flex-1 flex overflow-hidden">
        <div ref={esipaRef} className={`flex-1 min-w-0 ${activeTab === 'esipa' ? 'flex' : 'hidden'}`}>
          <EsipaExchanges flows={flows} proxyUp={!!proxyUp} sessionLabel={sessionLabel} links={links} expectedPlmn={expectedPlmn} bypassNote={bypassNote} onClear={() => void bridge.clear(true)} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'proxy' ? 'flex' : 'hidden'}`}>
          <ProxyTab bridge={bridge} sessionLabel={sessionLabel} session={session} flows={flows} onClearLogs={() => void bridge.clear(false)} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'asn1' ? 'flex' : 'hidden'}`}>
          <Asn1Parser onSaveFile={saveTabFile} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'dns' ? 'flex' : 'hidden'}`}>
          <DnsTab bridge={bridge} sessionLabel={sessionLabel} dns={session?.dns} correlation={correlation} onClear={() => void bridge.clear(false)} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'network' ? 'flex' : 'hidden'}`}>
          <NetworkTab cat={cat} sessionLabel={sessionLabel} events={session?.catEvents} onClear={() => void cat.clear(false)} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'apdu' ? 'flex' : 'hidden'}`}>
          <ApduTab cat={cat} sessionLabel={sessionLabel} apdus={session?.apdus} items={session?.items} onClear={() => void cat.clear(false)} />
        </div>
        {/* The panel belongs to the live tabs; the ASN.1 parser works on its own input, as in comXplorer. */}
        {activeTab !== 'asn1' && (
          <ActionPanel
            bridge={bridge}
            sessionLabel={sessionLabel}
            onLoadSession={() => void openPicker()}
            onCloseSession={() => setSession(null)}
            onExportFlows={exportFlows}
            onExportEsipa={exportEsipa}
            onExportTable={exportTable}
            onExportApdu={exportApdu}
            onExportTlsDns={exportTlsDns}
            onScreenshot={screenshot}
            hasFlows={flows.length > 0}
            hasApdus={(session ? session.items : cat.items).length > 0}
            cat={cat}
            onConnectEuicc={cat.openPicker}
            onInfo={() => setLabSetup(true)}
          />
        )}
      </div>

      {cat.pickerOpen && cat.bridgeStatus === 'online' && <PcscReaderPicker pcsc={cat.pcscView} onSelect={reader => { void cat.select(reader); setActiveTab('network'); }} />}
      {labSetup && <LabSetupDialog bridge={bridge} onClose={() => setLabSetup(false)} />}
      {picker && <SessionPicker sessions={picker.sessions} error={picker.error} onPick={s => void loadBridgeSession(s)} onFolder={() => void loadFolder()} onClose={() => setPicker(null)} />}
    </div>
  );
}

export default App;
