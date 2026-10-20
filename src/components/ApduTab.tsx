/**
 * The APDU exchanges tab (PLAN.md §4.4): PcscReaderViewer's grid — ETSI
 * Instruction · Timestamp · Duration · APDU Command · APDU Response — over the
 * emulator's APDUs, with its row styling (teal commands, amber responses, SW
 * colouring, hover-only row numbers, CopyButtons); a row unfolds into the
 * byte-by-byte COMPREHENSION-TLV table of ctlv.ts; an embedded Session overview
 * from sessionAnalyzer.ts.
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import { FileText, Search, Trash2, ArrowDownToLine, LayoutList } from 'lucide-react';
import { CopyButton } from './CopyButton';
import { SessionOverview } from './SessionOverview';
import { describeStatusWord, spacedHex } from '../pcsc/pcscApdu';
import { parseBerWrappedCtlvs, parseCtlvSequence, type ParsedCtlv } from '../utils/ctlv';
import type { TraceItem } from '../types';
import type { ApduItem, CatBridge } from '../live/useCatBridge';

const swTone = (sw: string) => (sw === '9000' || /^91/.test(sw) ? 'text-[#4ade80]' : /^(61|62|63|9F)/.test(sw) ? 'text-[#fbbf24]' : 'text-[#f87171]');

/** The COMPREHENSION-TLVs of a row: the FETCH response (D0 …), the TERMINAL RESPONSE body, the ENVELOPE body. */
function tlvsOf(a: ApduItem): { title: string; tlvs: ParsedCtlv[] }[] {
  const out: { title: string; tlvs: ParsedCtlv[] }[] = [];
  const cmd = a.commandHex.toLowerCase();
  const ins = cmd.slice(2, 4);
  if (ins === '12' && a.responseHex.length > 4) out.push({ title: 'Proactive command (FETCH response)', tlvs: parseBerWrappedCtlvs(a.responseHex.toLowerCase().slice(0, -4)) });
  if (ins === '14' && cmd.length > 10) out.push({ title: 'TERMINAL RESPONSE', tlvs: parseCtlvSequence(cmd.slice(10)) });
  if (ins === 'c2' && cmd.length > 10) out.push({ title: 'ENVELOPE', tlvs: parseBerWrappedCtlvs(cmd.slice(10)) });
  return out;
}

function TlvTable({ tlvs }: { tlvs: ParsedCtlv[] }) {
  return (
    <div className="rounded-lg border border-[#252a3a] overflow-hidden">
      <div className="grid grid-cols-[minmax(160px,220px)_minmax(120px,1fr)_minmax(0,2fr)] bg-[#161a26] text-[10px] font-semibold text-[#6b7290] uppercase tracking-wider">
        <div className="px-2 py-1">Object</div><div className="px-2 py-1">Bytes</div><div className="px-2 py-1">Meaning</div>
      </div>
      {tlvs.map((t, i) => (
        <div key={i} className="border-t border-[#171b27]">
          <div className="grid grid-cols-[minmax(160px,220px)_minmax(120px,1fr)_minmax(0,2fr)] text-[11px] bg-[#0f1320]">
            <div className="px-2 py-1 text-[#c8ccd8] font-medium">{t.tagName}{t.comprehensionRequired ? <span className="text-[#6b7290]"> (CR)</span> : null}</div>
            <div className="px-2 py-1 font-mono text-[#5eead4] break-all">{t.rawHex}</div>
            <div className="px-2 py-1 text-[#8b92a8] break-words">{t.summary}</div>
          </div>
          {t.fields.map((f, j) => (
            <div key={j} className="grid grid-cols-[minmax(160px,220px)_minmax(120px,1fr)_minmax(0,2fr)] text-[11px]">
              <div className="px-2 py-0.5 pl-5 text-[#6b7290]">{f.label}</div>
              <div className="px-2 py-0.5 font-mono text-[#94a3b8] break-all">{f.hex}</div>
              <div className="px-2 py-0.5 text-[#8b92a8] break-words">{f.meaning}</div>
            </div>
          ))}
        </div>
      ))}
    </div>
  );
}

function ResponseCell({ a, open }: { a: ApduItem; open: boolean }) {
  if (a.error) return <span className={`text-[#f87171] ${open ? 'wrap-break-word' : 'truncate'}`}>{a.error}</span>;
  const data = a.responseHex.slice(0, -4);
  const sw = a.responseHex.slice(-4);
  return (
    <span className={open ? 'break-all' : 'truncate'}>
      <span className="text-[#fbbf24]">{data}</span>
      <span className={`${swTone(sw)} font-semibold`} title={describeStatusWord(sw)}>{sw}</span>
    </span>
  );
}

const GRID = 'grid grid-cols-[250px_120px_100px_1fr_1fr]';

export function ApduTab({ cat, sessionLabel, apdus: offlineApdus, items: offlineItems, onClear }: { cat: CatBridge; sessionLabel: string; apdus?: ApduItem[]; items?: TraceItem[]; onClear: () => void }) {
  const apdus = sessionLabel && offlineApdus ? offlineApdus : cat.apdus;
  const items = sessionLabel && offlineItems ? offlineItems : cat.items;
  const [filter, setFilter] = useState('');
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const [follow, setFollow] = useState(true);
  const [overview, setOverview] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return q ? apdus.filter(a => `${a.instructionName} ${a.commandHex} ${a.responseHex} ${a.formattedTime} ${a.error ?? ''}`.toLowerCase().includes(q)) : apdus;
  }, [apdus, filter]);
  useEffect(() => { if (follow && scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight; }, [visible, follow]);
  const toggle = (id: number) => setExpanded(prev => { const n = new Set(prev); if (!n.delete(id)) n.add(id); return n; });
  const autoCount = apdus.filter(a => a.auto).length;
  const connected = !sessionLabel && !!cat.snapshot?.session;

  if (apdus.length === 0) {
    return (
      <div className="flex-1 flex items-center justify-center py-16 bg-[#0b0e17]">
        <div className="text-center max-w-md px-6">
          <FileText className={`w-16 h-16 mx-auto mb-4 text-[#252a3a] ${connected ? 'animate-pulse' : ''}`} strokeWidth={1.5} />
          <p className="text-[#5a6078] text-lg font-medium">No APDU exchanged yet</p>
          <p className="text-[#3a4058] text-sm mt-2">{connected ? 'The emulator is talking to the card — TERMINAL PROFILE, STATUS and the proactive commands appear here' : 'Connect the eUICC… from the panel — every APDU of the terminal emulator appears here, or load a session folder with apdus.jsonl'}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230]">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[#4a5068]" />
            <input type="text" placeholder="Filter APDUs (instruction, hex, time…)" value={filter} onChange={e => setFilter(e.target.value)} className="w-full pl-10 pr-4 py-2.5 bg-[#161a26] border border-[#252a3a] rounded-lg text-sm text-[#c8ccd8] placeholder:text-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors" />
          </div>
          <span className="text-xs text-[#4a5068]">{apdus.length} row(s){autoCount > 0 && ` · ${autoCount} sent automatically`}</span>
          <button onClick={() => setOverview(o => !o)} className={`flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors ${overview ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]' : 'bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4]'}`} title="The Session overview of comXplorer over these APDUs (channels, location, STATUS runs, terminal profile)">
            <LayoutList className="w-3.5 h-3.5" />
            Session overview
          </button>
          <button onClick={() => setFollow(f => !f)} className={`flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors ${follow ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]' : 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]'}`} title="Keep the newest row in view">
            <ArrowDownToLine className="w-3.5 h-3.5" />
            Follow
          </button>
          <button onClick={onClear} disabled={!!sessionLabel} className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#f87171] transition-colors disabled:opacity-40 disabled:cursor-not-allowed" title={sessionLabel ? 'Close the loaded session first' : 'Empty the list (apdus.jsonl keeps every APDU)'}>
            <Trash2 className="w-3.5 h-3.5" />
            Clear
          </button>
        </div>
      </div>
      {overview ? (
        <div className="flex-1 overflow-auto"><SessionOverview items={items} /></div>
      ) : (
        <>
          <div className={`${GRID} bg-[#161a26] border-b border-[#1e2230] sticky top-0 z-10`}>
            <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider">ETSI Instruction</div>
            <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">Timestamp</div>
            <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]" title="Time the card took to answer">Duration</div>
            <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">APDU Command</div>
            <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">APDU Response</div>
          </div>
          <div ref={scrollRef} className="flex-1 overflow-auto">
            {visible.map((a, idx) => {
              const isOpen = expanded.has(a.id);
              const sw = a.error ? '' : a.responseHex.slice(-4);
              return (
                <div key={a.id} data-apdu-id={a.id}>
                  <div onClick={() => toggle(a.id)} className={`${GRID} border-b border-[#171b27] transition-colors hover:bg-[#1a1e2c] cursor-pointer group ${idx % 2 === 0 ? 'bg-[#0d1019]' : 'bg-[#0f1320]'} ${isOpen ? 'bg-[#141926]' : ''}`}>
                    <div className="px-3 py-1 text-xs text-[#c0c4d4] flex items-start gap-2 min-w-0" title={a.instructionName}>
                      <span className="text-[#4a5068] text-[12px] font-mono shrink-0 opacity-0 group-hover:opacity-100 transition-opacity">{String(a.id).padStart(3, '0')}</span>
                      <span className={`${isOpen ? 'wrap-break-word' : 'truncate'} ${a.error ? 'text-[#f87171]' : ''}`}>{a.instructionName}</span>
                      {a.auto && <span className="text-[9px] font-semibold px-1 py-px rounded-sm border tracking-wider bg-[#161a26] text-[#6b7290] border-[#252a3a] shrink-0" title="Sent by the emulator after the card's 61xx / 6Cxx">AUTO</span>}
                      {a.manual && <span className="text-[9px] font-semibold px-1 py-px rounded-sm border tracking-wider bg-[#241533] text-[#c4b5fd] border-[#3b2a5a] shrink-0" title="Sent by hand (POST /transmit)">MANUAL</span>}
                    </div>
                    <div className="px-3 py-1 text-xs text-[#94a3b8] font-mono truncate border-l border-[#171b27]">{a.formattedTime}</div>
                    <div className="px-3 py-1 text-xs text-[#6b7290] font-mono truncate border-l border-[#171b27] text-right">{a.durationMs !== null ? `${a.durationMs.toFixed(1)} ms` : '—'}</div>
                    <div className="px-3 py-1 text-xs font-mono border-l border-[#171b27] flex items-start gap-1 min-w-0 text-[#5eead4]" title={a.commandHex}>
                      <span className={isOpen ? 'break-all' : 'truncate'}>{a.commandHex}</span>
                      <CopyButton text={a.commandHex} />
                    </div>
                    <div className="px-3 py-1 text-xs font-mono border-l border-[#171b27] flex items-start gap-1 min-w-0" title={a.error ?? a.responseHex}>
                      <ResponseCell a={a} open={isOpen} />
                      <CopyButton text={a.responseHex} />
                    </div>
                  </div>
                  {isOpen && (
                    <div className="px-4 py-2 border-b border-[#171b27] bg-[#12151f] text-xs text-[#8b92a8] space-y-2">
                      {sw && <p>Status word <span className={`font-mono font-semibold ${swTone(sw)}`}>{spacedHex(sw)}</span>{describeStatusWord(sw) && <> — {describeStatusWord(sw)}</>}{/^91/.test(sw) && <> — a proactive command of {parseInt(sw.slice(2), 16)} byte(s) waits for FETCH</>}</p>}
                      {a.responseHex.length > 4 && <p>{a.responseHex.length / 2 - 2} data byte(s)</p>}
                      {a.auto && <p>Sent automatically after the previous exchange's status word.</p>}
                      {a.error && <p className="text-[#fca5a5] wrap-break-word">{a.error}</p>}
                      {tlvsOf(a).map(t => (
                        <div key={t.title} className="space-y-1">
                          <p className="text-[#c8ccd8] font-medium">{t.title}</p>
                          <TlvTable tlvs={t.tlvs} />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
