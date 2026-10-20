/**
 * The DNS tab (PLAN.md §4.4, §4.6): one compact line per query the lab
 * responder answered — "A eim.test.example → 192.168.1.10 · local · 0.4 ms ·
 * shadow 15.188.250.192" — with the ID / flags / rcode / TTL chips, unfolded
 * into the detailed card (question, answer, upstream, the query and answer
 * bytes). The correlation chip "BIP channel 2 · SEND DATA #31" and the four
 * amber banners of the DNS correlation come with the CAT bridge (M3).
 */
import { useMemo, useState } from 'react';
import { Globe, Search, ChevronRight, Trash2, AlertTriangle } from 'lucide-react';
import { CopyButton } from './CopyButton';
import type { DnsEvent, ProxyBridge } from '../live/useProxyBridge';
import type { ResultTone } from '../utils/flowModel';
import type { DnsCorrelation } from '../utils/dnsCorrelation';

const TONE_STYLES: Record<ResultTone, string> = {
  ok: 'bg-[#0d2818] text-[#4ade80] border-[#1a4028]',
  ko: 'bg-[#2a0f12] text-[#f87171] border-[#452023]',
  warn: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]',
  neutral: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};

const SOURCE_STYLES: Record<string, string> = {
  local: 'bg-[#1a2a10] text-[#a3e635] border-[#2f4a1a]',
  forwarded: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]',
  shadow: 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]',
};

const clock = (ms: number) => {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
};

const hexDump = (hex: string) => (hex.match(/.{1,32}/g) ?? []).map((row, i) => `${(i * 16).toString(16).padStart(4, '0')}  ${(row.match(/.{2}/g) ?? []).join(' ')}`).join('\n');

function Tone({ text, tone, title }: { text: string; tone: ResultTone; title?: string }) {
  return <span className={`inline-block max-w-full truncate text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[tone]}`} title={title ?? text}>{text}</span>;
}

function Chip({ label, value, accent, copy }: { label: string; value: string; accent?: string; copy?: boolean }) {
  return (
    <div className="flex items-center gap-1.5 px-2.5 py-1 bg-[#161a26] rounded-lg border border-[#252a3a] text-xs group">
      <span className="text-[#6b7290]">{label}</span>
      <span className={`font-medium font-mono break-all ${accent ?? 'text-[#c8ccd8]'}`}>{value}</span>
      {copy && <CopyButton text={value} />}
    </div>
  );
}

function rcodeTone(e: DnsEvent): ResultTone {
  if (e.rcode === 'NOERROR') return e.answer === 'NODATA' ? 'neutral' : 'ok';
  if (e.rcode === 'NXDOMAIN') return 'warn';
  return 'ko';
}

function DnsCard({ e, chip }: { e: DnsEvent; chip?: string }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-2.5 flex flex-wrap items-center gap-2 border-b border-[#1e2230]">
        <span className="text-sm font-semibold text-[#e4e6ed]">{e.qtype} {e.qname}</span>
        <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border ${SOURCE_STYLES[e.source] ?? TONE_STYLES.neutral}`}>{e.source}</span>
        <Tone text={e.rcode} tone={rcodeTone(e)} />
      </div>
      <div className="px-4 py-3 space-y-3">
        <div className="flex flex-wrap gap-2">
          <Chip label="From" value={e.from} />
          <Chip label="ID" value={e.dnsId !== null ? `0x${e.dnsId.toString(16).toUpperCase().padStart(4, '0')}` : '—'} copy />
          <Chip label="Flags" value={e.flags ?? '—'} />
          <Chip label="Answer" value={e.answer || '—'} accent="text-[#5eead4]" />
          <Chip label="TTL" value={e.ttl !== null && e.ttl !== undefined ? `${e.ttl} s` : '—'} />
          <Chip label="Round trip" value={`${e.ms.toFixed(1)} ms`} />
          {e.upstream && <Chip label="Upstream" value={e.upstream} />}
          {e.shadow && <Chip label="Shadow" value={`${e.shadow.addresses.join(', ') || e.shadow.rcode} (${e.shadow.upstream}) — the network would have said`} accent="text-[#c4b5fd]" />}
          <Chip label="At" value={clock(e.time)} />
          {chip && <Chip label="APDU plane" value={chip} accent="text-[#c4b5fd]" />}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          {[['Query', e.queryHex], ['Answer', e.answerHex]].map(([title, hex]) => (
            <div key={title} className="bg-[#12151f] rounded-lg border border-[#1e2230] overflow-hidden">
              <div className="px-3 py-1.5 flex items-center gap-2 border-b border-[#1e2230] text-[11px]">
                <span className="font-semibold text-[#e4e6ed]">{title}</span>
                <span className="text-[#6b7290]">{hex.length / 2} byte(s)</span>
                <span className="ml-auto"><CopyButton text={hex} /></span>
              </div>
              <pre className="px-3 py-2 text-[11px] font-mono text-[#c8ccd8] whitespace-pre overflow-auto max-h-48">{hexDump(hex) || '(empty)'}</pre>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

const GRID = 'grid grid-cols-[22px_70px_minmax(0,1fr)_110px_90px_80px_150px]';

export function DnsTab({ bridge, sessionLabel, dns: offlineDns, correlation, onClear }: { bridge: ProxyBridge; sessionLabel: string; dns?: DnsEvent[]; correlation?: DnsCorrelation; onClear: () => void }) {
  const events = sessionLabel && offlineDns ? offlineDns : bridge.dns;
  const s = bridge.snapshot;
  const [filter, setFilter] = useState('');
  const [sources, setSources] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const counts = useMemo(() => ({ local: events.filter(e => e.source === 'local').length, forwarded: events.filter(e => e.source === 'forwarded').length, shadow: events.filter(e => e.shadow).length }), [events]);
  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return events.filter(e => (!sources.size || sources.has(e.source)) && (!q || `${e.qtype} ${e.qname} ${e.answer} ${e.source} ${e.rcode} ${e.from} ${e.shadow?.addresses.join(' ') ?? ''}`.toLowerCase().includes(q)));
  }, [events, filter, sources]);
  const toggle = (seq: number) => setExpanded(prev => { const n = new Set(prev); if (!n.delete(seq)) n.add(seq); return n; });
  const chip = (active: boolean, onClick: () => void, label: React.ReactNode, title?: string) => (
    <button onClick={onClick} title={title} className={`text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors ${active ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]' : 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]'}`}>{label}</button>
  );
  const bind = s?.dns.bind ?? `${s?.dns.fqdn ? '' : ''}192.168.1.10:53`;

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230] space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[#4a5068]" />
            <input type="text" placeholder="Filter queries (name, answer, source, rcode, client…)" value={filter} onChange={e => setFilter(e.target.value)} className="w-full pl-10 pr-4 py-2.5 bg-[#161a26] border border-[#252a3a] rounded-lg text-sm text-[#c8ccd8] placeholder:text-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors" />
          </div>
          <button onClick={onClear} disabled={events.length === 0 || !!sessionLabel} className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#f87171] transition-colors disabled:opacity-40 disabled:cursor-not-allowed" title={sessionLabel ? 'Close the loaded session first' : 'Empty the list (dns.jsonl keeps every query)'}>
            <Trash2 className="w-3.5 h-3.5" />
            Clear
          </button>
          {s && !sessionLabel && (
            <span className="text-xs text-[#6b7290]">
              {s.dns.state === 'running' ? `responder on ${s.dns.bind} · ${s.dns.fqdn} → ${s.dns.answers} · others → ${s.dns.upstream}${s.dns.shadow ? ' · shadow on' : ''}` : s.dns.state === 'failed' ? 'responder failed — see the Proxy tab' : 'responder off'}
            </span>
          )}
        </div>
        {correlation && correlation.banners.length > 0 && (
          <div className="space-y-1.5">
            {correlation.banners.map(b => (
              <div key={`${b.kind}-${b.text}`} className="flex items-start gap-2 rounded-xl border border-[#40300a] bg-[#281d0d] px-3 py-2 text-xs text-[#fbbf24]">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span><span className="font-semibold">BIP channel {b.channelId}{b.dnsSeq ? ` · DNS row ${b.dnsSeq}` : ''}</span> — {b.text}</span>
              </div>
            ))}
          </div>
        )}
        {events.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {(['local', 'forwarded'] as const).map(src => chip(!sources.size || sources.has(src), () => setSources(prev => { const n = new Set(prev); if (!n.delete(src)) n.add(src); return n; }), <>{src} <span className="opacity-60">{counts[src]}</span></>))}
            <span className="text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#8b92a8]">{events.length} queries · {counts.local} local · {counts.forwarded} forwarded · {counts.shadow} shadow</span>
          </div>
        )}
      </div>

      <div className="flex-1 overflow-auto p-4 space-y-4">
        {events.length === 0 ? (
          <div className="flex items-center justify-center py-16">
            <div className="text-center max-w-md">
              <Globe className={`w-16 h-16 mx-auto mb-4 text-[#252a3a] ${s?.dns.state === 'running' ? 'animate-pulse' : ''}`} strokeWidth={1.5} />
              <p className="text-[#5a6078] text-lg font-medium">No DNS query yet</p>
              <p className="text-[#3a4058] text-sm mt-2">The eUICC's queries to {bind} appear here with their answer and their BIP channel</p>
            </div>
          </div>
        ) : (
          <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
            <div className="overflow-x-auto">
              <div className="min-w-[760px]">
                <div className={`${GRID} bg-[#161a26] text-[#6b7290] text-xs`}>
                  <div />
                  <div className="px-2 py-2 font-semibold uppercase tracking-wider">Type</div>
                  <div className="px-2 py-2 font-semibold uppercase tracking-wider">Query → answer</div>
                  <div className="px-2 py-2 font-semibold uppercase tracking-wider">Time</div>
                  <div className="px-2 py-2 font-semibold uppercase tracking-wider">Source</div>
                  <div className="px-2 py-2 font-semibold uppercase tracking-wider">Round trip</div>
                  <div className="px-2 py-2 font-semibold uppercase tracking-wider">Result</div>
                </div>
                {visible.map(e => {
                  const open = expanded.has(e.seq);
                  return (
                    <div key={e.seq} data-dns-key={e.seq} className="border-t border-[#171b27]">
                      <div onClick={() => toggle(e.seq)} className={`${GRID} items-center text-xs cursor-pointer transition-colors ${open ? 'bg-[#141926]' : 'hover:bg-[#12151f]'}`}>
                        <div className="pl-1.5 py-1.5"><ChevronRight className={`w-3.5 h-3.5 text-[#6b7290] transition-transform ${open ? 'rotate-90' : ''}`} /></div>
                        <div className="px-2 py-1.5 font-mono text-[11px] text-[#c8ccd8]">{e.qtype}</div>
                        <div className="px-2 py-1.5 min-w-0 text-[11px] truncate whitespace-nowrap">
                          <span className="font-mono text-[#5eead4]">{e.qname}</span>
                          <span className="text-[#4a5068]"> → </span>
                          <span className="font-mono text-[#c8ccd8]">{e.answer}</span>
                          {e.shadow && <span className="text-[#6b7290]"> · shadow {e.shadow.addresses.join(', ') || e.shadow.rcode}</span>}
                          <span className="text-[#4a5068]"> · from {e.from}</span>
                        </div>
                        <div className="px-2 py-1.5 font-mono text-[11px] text-[#94a3b8]">{clock(e.time)}</div>
                        <div className="px-2 py-1.5"><span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border ${SOURCE_STYLES[e.source] ?? TONE_STYLES.neutral}`}>{e.source}</span></div>
                        <div className="px-2 py-1.5 font-mono text-[11px] text-[#c8ccd8]">{e.ms.toFixed(1)} ms</div>
                        <div className="px-2 py-1.5 flex items-center gap-1.5 min-w-0">
                          <Tone text={e.rcode} tone={rcodeTone(e)} />
                          {e.ttl !== null && e.ttl !== undefined && <span className="text-[11px] text-[#6b7290]">TTL {e.ttl}</span>}
                          {correlation?.chips.get(e.seq) && <span className="text-[11px] font-semibold px-2 py-0.5 rounded-md border bg-[#241533] text-[#c4b5fd] border-[#3b2a5a] truncate" title="The SEND DATA on the APDU plane that carried this query (same 16-bit ID)">{correlation.chips.get(e.seq)!.text}</span>}
                        </div>
                      </div>
                      {open && <div className="px-3 pb-3 pt-1 bg-[#0b0e17]/60"><DnsCard e={e} chip={correlation?.chips.get(e.seq)?.text} /></div>}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
