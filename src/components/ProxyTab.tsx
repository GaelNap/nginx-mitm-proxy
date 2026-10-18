/**
 * The Proxy tab (PLAN.md §4.4) in its M1 form: the nginx, mitmproxy and DNS
 * responder cards with their state dots, the consistency status lines, and a
 * LiveTraceViewer-style log viewer with NGINX, MITM, DNS and BRIDGE badges.
 * The TLS & HTTP list, the Wireshark card and the buttons that drive nginx
 * come with M2.
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import { Shield, Server, Globe, Trash2, ArrowDownToLine, FlaskConical, RefreshCw, Bug, FileCode2, Play, Square, X } from 'lucide-react';
import { CopyButton } from './CopyButton';
import type { ProxyBridge, LogLine } from '../live/useProxyBridge';

const BADGES: Record<string, { label: string; className: string }> = {
  'nginx-access': { label: 'NGINX', className: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]' },
  'nginx-error': { label: 'NGINX', className: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]' },
  mitm: { label: 'MITM', className: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]' },
  dns: { label: 'DNS', className: 'bg-[#1a2a10] text-[#a3e635] border-[#2f4a1a]' },
  bridge: { label: 'BRIDGE', className: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]' },
};

const clock = (ms: number) => {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
};

/** An nginx access-log line (JSON) rendered short: method path → status, TLS facts. */
function accessLine(line: string): string {
  try {
    const j = JSON.parse(line) as Record<string, unknown>;
    if (!j.rid) return line;
    return `${j.req || '(no request)'} → ${j.status} · ${j.client} · ${j.proto} ${j.cipher} ${j.curve}${j.sni ? ` · SNI ${j.sni}` : ''} · ${j.resp_bytes} B · ${j.rt} s · conn ${j.conn}/${j.conn_req}`;
  } catch {
    return line;
  }
}

const SMALL_BUTTON = 'flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4] disabled:opacity-40 disabled:cursor-not-allowed';

function Card({ icon: Icon, title, state, lines, actions, notes, children }: { icon: typeof Shield; title: string; state: 'ok' | 'wait' | 'ko' | 'off'; lines: { label: string; value: string }[]; actions?: React.ReactNode; notes?: { text: string; tone: 'ko' | 'warn' }[]; children?: React.ReactNode }) {
  const dot = state === 'ok' ? 'bg-[#4ade80]' : state === 'wait' ? 'bg-[#fbbf24] animate-pulse' : state === 'ko' ? 'bg-[#f87171]' : 'bg-[#4a5068]';
  return (
    <div className="flex-1 min-w-[240px] bg-[#0f1320] rounded-xl border border-[#1e2230] px-4 py-3">
      <div className="flex items-center gap-2 mb-2">
        <Icon className="w-4 h-4 text-[#3b82f6]" />
        <span className="text-sm font-semibold text-[#e4e6ed]">{title}</span>
        <span className={`ml-auto inline-block w-2 h-2 rounded-full ${dot}`} />
      </div>
      <div className="space-y-1">
        {lines.map(l => (
          <div key={l.label} className="flex items-baseline gap-2 text-xs min-w-0">
            <span className="text-[#6b7290] shrink-0">{l.label}</span>
            <span className="font-mono text-[#c8ccd8] truncate" title={l.value}>{l.value}</span>
          </div>
        ))}
      </div>
      {notes?.map(n => (
        <p key={n.text} className={`text-xs mt-2 ${n.tone === 'ko' ? 'text-[#f87171]' : 'text-[#fbbf24]'}`}>{n.text}</p>
      ))}
      {actions && <div className="flex flex-wrap gap-1.5 mt-3">{actions}</div>}
      {children}
    </div>
  );
}

/** A command's output, as comXplorer shows a command: monospace box with a copy button and a close button. */
function CommandBox({ title, text, onClose }: { title: string; text: string; onClose: () => void }) {
  return (
    <div className="mt-3 bg-[#0b0e17] rounded-lg border border-[#252a3a]">
      <div className="flex items-center gap-2 px-2.5 py-1.5 border-b border-[#1e2230] text-[11px]">
        <span className="font-mono text-[#8b92a8]">{title}</span>
        <span className="ml-auto flex items-center gap-1">
          <CopyButton text={text} />
          <button onClick={onClose} title="Close" className="p-1 rounded text-[#6b7290] hover:text-[#c0c4d4]"><X className="w-3.5 h-3.5" /></button>
        </span>
      </div>
      <pre className="px-2.5 py-2 text-[11px] font-mono text-[#c8ccd8] whitespace-pre-wrap break-all max-h-72 overflow-auto">{text || '(no output)'}</pre>
    </div>
  );
}

export function ProxyTab({ bridge, sessionLabel, onClearLogs }: { bridge: ProxyBridge; sessionLabel: string; onClearLogs: () => void }) {
  const s = bridge.snapshot;
  const [follow, setFollow] = useState(true);
  const [sources, setSources] = useState<Set<string>>(new Set());
  const [command, setCommand] = useState<{ title: string; text: string } | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  /** One of the nginx / mitmdump buttons (PLAN §4.1, §4.2 UI representation); the output lands in a Command box. */
  const act = async (name: string, title: string, fn: () => Promise<{ output?: string; ok?: boolean; message?: string } | { reload?: { output: string } }>) => {
    setBusyAction(name);
    try {
      const r = await fn();
      const text = 'output' in r && r.output !== undefined ? r.output : 'reload' in r && r.reload ? r.reload.output : JSON.stringify(r);
      setCommand({ title, text: String(text) });
    } catch (err) {
      setCommand({ title, text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyAction(null);
    }
  };
  const nginxUp = s?.nginx.state === 'running';
  const canDrive = bridge.bridgeStatus === 'online' && !sessionLabel;
  const listRef = useRef<HTMLDivElement>(null);
  const logs = bridge.logs;
  const visible = useMemo(() => (sources.size ? logs.filter(l => sources.has(l.source)) : logs), [logs, sources]);

  useEffect(() => {
    if (follow && listRef.current) listRef.current.scrollTop = listRef.current.scrollHeight;
  }, [visible, follow]);

  const seen = useMemo(() => [...new Set(logs.map(l => l.source))], [logs]);
  const addonAge = s?.mitm.addonSeenAt ? `${((s.mitm.addonSilentMs ?? 0) / 1000).toFixed(1)} s ago` : 'never';
  const nginxState = !s ? 'off' : s.nginx.state === 'running' ? 'ok' : s.nginx.state === 'starting' ? 'wait' : s.nginx.state === 'failed' ? 'ko' : 'off';
  const mitmState = !s ? 'off' : s.mitm.state === 'running' ? 'ok' : s.mitm.state === 'starting' ? 'wait' : s.mitm.state === 'failed' ? 'ko' : 'off';
  const toggleSource = (src: string) => setSources(prev => { const n = new Set(prev); if (!n.delete(src)) n.add(src); return n; });

  if (!s && !sessionLabel) {
    return (
      <div className="flex-1 flex items-center justify-center py-16 bg-[#0b0e17]">
        <div className="text-center max-w-md px-6">
          <Shield className="w-16 h-16 mx-auto mb-4 text-[#252a3a]" strokeWidth={1.5} />
          <p className="text-[#5a6078] text-lg font-medium">The proxy is not running</p>
          <p className="text-[#3a4058] text-sm mt-2">Start it from the panel on the right, or load a session folder</p>
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230] space-y-3">
        <div className="flex flex-wrap gap-3">
          <Card
            icon={Shield}
            title="nginx"
            state={nginxState}
            lines={[
              { label: 'state', value: s ? `${s.nginx.state}${s.nginx.source ? ` (${s.nginx.source})` : ''}${s.nginx.debug ? ' · error_log debug' : ''}` : sessionLabel ? 'offline' : '—' },
              { label: 'pid', value: s?.nginx.pid ? String(s.nginx.pid) : '—' },
              { label: 'listen', value: s?.nginx.listen.length ? s.nginx.listen.join(', ') : 'from lab.conf' },
              { label: 'nginx -t', value: s?.nginx.test ? (s.nginx.test.ok ? 'ok' : 'failed') : 'not run yet' },
            ]}
            notes={[...(s?.nginx.state === 'failed' && s.nginx.error ? [{ text: s.nginx.error.split('\n').slice(-1)[0], tone: 'ko' as const }] : []), ...(s?.nginx.hints ?? [])]}
            actions={s && (
              <>
                <button onClick={() => void act('test', 'nginx -t', () => bridge.post('/nginx/test'))} disabled={!canDrive || busyAction !== null} className={SMALL_BUTTON} title="nginx -t with the repository's nginx.conf and the rendered lab.conf"><FlaskConical className="w-3.5 h-3.5" />Test config</button>
                {nginxUp ? (
                  <button onClick={() => void act('stop', 'nginx -s stop', () => bridge.post('/nginx/stop'))} disabled={!canDrive || busyAction !== null} className={SMALL_BUTTON} title="nginx -s stop, then the master's process tree"><Square className="w-3.5 h-3.5" />Stop nginx</button>
                ) : (
                  <button onClick={() => void act('start', 'nginx', () => bridge.post('/nginx/start'))} disabled={!canDrive || busyAction !== null} className={SMALL_BUTTON} title="nginx -t, then nginx with the same -p / -c pair"><Play className="w-3.5 h-3.5" />Start nginx</button>
                )}
                <button onClick={() => void act('reload', 'nginx -s reload', () => bridge.post('/nginx/reload'))} disabled={!canDrive || !nginxUp || busyAction !== null} className={SMALL_BUTTON} title="Render lab.conf again and nginx -s reload"><RefreshCw className="w-3.5 h-3.5" />Reload</button>
                <button onClick={() => void act('debug', `Debug handshake ${s.nginx.debug ? 'off' : 'on'}`, () => bridge.post('/nginx/debug', { on: !s.nginx.debug }))} disabled={!canDrive || busyAction !== null} className={`${SMALL_BUTTON} ${s.nginx.debug ? 'text-[#fbbf24] border-[#40300a]' : ''}`} title="Server-level error_log debug in the rendered lab.conf, then a reload — it reaches the TLS handshake (PLAN §4.1)"><Bug className="w-3.5 h-3.5" />Debug handshake</button>
                <button onClick={() => void act('effective', 'nginx -T', async () => { const res = await fetch(`${bridge.bridgeUrl}/nginx/effective`); return res.json(); })} disabled={!canDrive || busyAction !== null} className={SMALL_BUTTON} title="nginx -T: the configuration nginx reads, as it reads it"><FileCode2 className="w-3.5 h-3.5" />Show effective config</button>
              </>
            )}
          >
            {command && /^nginx/.test(command.title) || command?.title.startsWith('Debug') ? <CommandBox title={command!.title} text={command!.text} onClose={() => setCommand(null)} /> : null}
          </Card>
          <Card
            icon={Server}
            title="mitmproxy"
            state={mitmState}
            lines={[
              { label: 'listen', value: s?.mitm.listen ?? '—' },
              { label: 'upstream', value: s?.mitm.upstream ?? '—' },
              { label: 'SNI sent', value: s?.mitm.sni ?? '—' },
              { label: 'pid', value: s?.mitm.pid ? `${s.mitm.pid}${s.mitm.restarts ? ` · restarted ${s.mitm.restarts}×` : ''}` : '—' },
              { label: 'addon', value: s ? (s.mitm.addonState === 'never' ? 'has not reported' : s.mitm.addonState === 'silent' ? `silent for ${addonAge} — reading flows.jsonl directly` : `last seen ${addonAge}`) : '—' },
            ]}
            notes={[...(s?.mitm.state === 'failed' && s.mitm.error ? [{ text: `${s.mitm.error}${s.mitm.restart === 'off' ? '' : ' — restarted automatically up to 3 times'}`, tone: 'ko' as const }] : []), ...(s?.mitm.hints ?? [])]}
            actions={s && (
              s.mitm.state === 'running' || s.mitm.state === 'starting' ? (
                <button onClick={() => void act('mitm-stop', 'mitmdump stop', () => bridge.post('/mitm/stop'))} disabled={!canDrive || busyAction !== null} className={SMALL_BUTTON} title="kill, then taskkill /T /F after 1.5 s"><Square className="w-3.5 h-3.5" />Stop mitmdump</button>
              ) : (
                <button onClick={() => void act('mitm-start', 'mitmdump', () => bridge.post('/mitm/start'))} disabled={!canDrive || busyAction !== null} className={SMALL_BUTTON} title="The A.2 command line with the key log in the session folder"><Play className="w-3.5 h-3.5" />Start mitmdump</button>
              )
            )}
          >
            {command && /^mitmdump/.test(command.title) ? <CommandBox title={command.title} text={command.text} onClose={() => setCommand(null)} /> : null}
          </Card>
          <Card icon={Globe} title="DNS responder" state={s?.dns.state === 'running' ? 'ok' : 'off'} lines={[
            { label: 'bound', value: s?.dns.bind ?? (s?.dns.note ?? '—') },
            { label: 'queries', value: s ? `${s.dns.queries} · shadow ${s.dns.shadow ? 'on' : 'off'} · TCP ${s.dns.tcp ? 'on' : 'off'}` : '—' },
          ]} />
        </div>
        {s && s.consistency.length > 0 && (
          <div className="space-y-1">
            {s.consistency.map(c => (
              <p key={c.text} className={`text-xs ${c.tone === 'ko' ? 'text-[#f87171]' : c.tone === 'warn' ? 'text-[#fbbf24]' : 'text-[#6b7290]'}`}>{c.text}</p>
            ))}
          </div>
        )}
      </div>

      <div className="px-4 py-2 flex flex-wrap items-center gap-2 border-b border-[#1e2230]">
        <span className="text-sm font-bold text-[#e4e6ed]">Logs</span>
        <span className="text-xs text-[#4a5068] bg-[#161a26] px-2 py-0.5 rounded-full border border-[#252a3a]">{visible.length}</span>
        <div className="flex flex-wrap gap-1.5 ml-2">
          {seen.map(src => (
            <button key={src} onClick={() => toggleSource(src)} className={`text-[11px] px-2.5 py-1 rounded-lg border transition-colors ${!sources.size || sources.has(src) ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]' : 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]'}`}>
              {src}
            </button>
          ))}
        </div>
        <button onClick={() => setFollow(f => !f)} className={`ml-auto flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-lg border transition-colors ${follow ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]' : 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]'}`} title="Keep the newest line in view">
          <ArrowDownToLine className="w-3.5 h-3.5" />
          Follow
        </button>
        <button onClick={onClearLogs} disabled={logs.length === 0} className="flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#f87171] transition-colors disabled:opacity-40" title="Empty the log view">
          <Trash2 className="w-3.5 h-3.5" />
          Clear
        </button>
      </div>

      <div ref={listRef} className="flex-1 overflow-auto font-mono text-[11px]">
        {visible.length === 0 ? (
          <p className="p-4 text-[#4a5068]">No log line yet — nginx's access and error logs, mitmdump's console and the bridge's own lines appear here.</p>
        ) : (
          visible.map((l: LogLine) => {
            const badge = BADGES[l.source] ?? { label: l.source.toUpperCase(), className: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]' };
            const text = l.source === 'nginx-access' ? accessLine(l.line) : l.line;
            const error = l.source === 'nginx-error' && /\[(error|crit|alert|emerg)\]/.test(l.line);
            return (
              <div key={l.seq} className="flex items-start gap-2 px-3 py-0.5 border-b border-[#171b27] hover:bg-[#0f1320]">
                <span className="text-[#94a3b8] shrink-0 w-[92px]">{clock(l.time)}</span>
                <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider shrink-0 ${badge.className}`}>{badge.label}</span>
                <span className={`min-w-0 break-all ${error ? 'text-[#f87171]' : l.source === 'nginx-access' ? 'text-[#c8ccd8]' : 'text-[#8b92a8]'}`}>{text}</span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
