import { useEffect, useRef, useState } from 'react';
import { Radio, Search, X, Trash2, Wrench, AlertTriangle } from 'lucide-react';
import type { LiveTraceLine } from './simtraceParser';
import type { LiveStatus } from './useSimtraceLive';
import { CopyButton } from '../components/CopyButton';

interface LiveTraceViewerProps {
  lines: LiveTraceLine[];
  status: LiveStatus;
  error: string;
  onClear: () => void;
  onClose: () => void;
}

const TYPE_BADGES: Record<LiveTraceLine['type'], string> = {
  TPDU: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]',
  FRAGMENT: 'bg-[#2a0f12] text-[#f87171] border-[#452023]',
  ATR: 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]',
  PPS: 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]',
  INFO: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};

const TYPE_LABELS: Record<LiveTraceLine['type'], string> = {
  TPDU: 'TPDU',
  FRAGMENT: 'FRAG',
  ATR: 'ATR',
  PPS: 'PPS',
  INFO: 'INFO',
};

function StatusDot({ status }: { status: LiveStatus }) {
  const color =
    status === 'streaming'
      ? 'bg-[#4ade80] animate-pulse'
      : status === 'connecting'
        ? 'bg-[#fbbf24] animate-pulse'
        : status === 'error' || status === 'exited'
          ? 'bg-[#f87171]'
          : 'bg-[#4a5068]';
  return <span className={`inline-block w-2 h-2 rounded-full ${color}`} />;
}

const STATUS_TEXT: Record<LiveStatus, string> = {
  idle: 'Idle',
  connecting: 'Connecting to the SIMtrace bridge…',
  streaming: 'Live — streaming from simtrace2-napcom',
  stopped: 'Stopped',
  exited: 'Process exited',
  error: 'Error',
};

/** Small marker next to the type badge: rebuilt exchange, or sniffer flags on a line shown as is. */
function LineMarker({ line }: { line: LiveTraceLine }) {
  if (line.type === 'TPDU' && line.fragmentCount > 1) {
    return (
      <span
        className="inline-flex items-center gap-0.5 text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider bg-[#1a2a10] text-[#a3e635] border-[#2f4a1a]"
        title={line.note}
      >
        <Wrench className="w-2.5 h-2.5" />
        ×{line.fragmentCount}
      </span>
    );
  }
  if (line.type === 'FRAGMENT') {
    return (
      <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider bg-[#2a0f12]/60 text-[#f87171] border-[#452023]" title={line.note}>
        ×{line.fragmentCount}
      </span>
    );
  }
  if (line.flags.length > 0) {
    return (
      <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider bg-[#281d0d] text-[#fbbf24] border-[#40300a]" title={line.flags.join(', ')}>
        {line.flags.join(', ')}
      </span>
    );
  }
  return null;
}

export function LiveTraceViewer({ lines, status, error, onClear, onClose }: LiveTraceViewerProps) {
  const [filter, setFilter] = useState('');
  // Like the file viewer: one line per exchange, clicking one unfolds it.
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const scrollRef = useRef<HTMLDivElement>(null);
  const stickToBottomRef = useRef(true);

  const toggleRow = (id: number) =>
    setExpanded(prev => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  const filtered = filter
    ? lines.filter(
        l =>
          l.instructionName.toLowerCase().includes(filter.toLowerCase()) ||
          l.commandHex.toLowerCase().includes(filter.toLowerCase()) ||
          l.responseHex.toLowerCase().includes(filter.toLowerCase()) ||
          l.raw.toLowerCase().includes(filter.toLowerCase()) ||
          l.flags.some(f => f.includes(filter.toLowerCase()))
      )
    : lines;

  useEffect(() => {
    if (stickToBottomRef.current && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [filtered.length]);

  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    stickToBottomRef.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 48;
  };

  let tpduCount = 0;
  let rebuiltCount = 0;
  let fragmentRows = 0;
  let fragmentLines = 0;
  for (const l of lines) {
    if (l.type === 'TPDU') {
      tpduCount++;
      if (l.fragmentCount > 1) rebuiltCount++;
    } else if (l.type === 'FRAGMENT') {
      fragmentRows++;
      fragmentLines += l.fragmentCount;
    }
  }

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden" id="live-trace-viewer">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230]">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <Radio className="w-4 h-4 text-[#3b82f6]" />
            <span className="text-sm font-bold text-[#e4e6ed]">SYSMOCOM live trace</span>
            <span className="flex items-center gap-1.5 text-xs text-[#8b92a8]">
              <StatusDot status={status} />
              {STATUS_TEXT[status]}
            </span>
          </div>
          <span className="text-xs text-[#4a5068]">
            {lines.length} line(s) · {tpduCount} TPDU
            {rebuiltCount > 0 && (
              <span className="text-[#a3e635]" title="Exchanges the sniffer printed in pieces (malformed / incomplete) and that were put back together">
                {' '}· {rebuiltCount} rebuilt
              </span>
            )}
            {fragmentRows > 0 && (
              <span className="text-[#f87171]" title="Sniffer lines flagged malformed / incomplete whose bytes do not add up to a complete exchange">
                {' '}· {fragmentLines} fragment line(s) in {fragmentRows} row(s)
              </span>
            )}
          </span>
          <div className="relative flex-1 min-w-[200px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[#4a5068]" />
            <input
              type="text"
              placeholder="Filter live trace (instruction, bytes, malformed…)"
              value={filter}
              onChange={e => setFilter(e.target.value)}
              className="w-full pl-10 pr-4 py-2 bg-[#161a26] border border-[#252a3a] rounded-lg text-sm text-[#c8ccd8] placeholder:text-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors"
            />
          </div>
          <button
            onClick={onClear}
            className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors"
          >
            <Trash2 className="w-3 h-3" /> Clear
          </button>
          <button
            onClick={onClose}
            title="Stop the live trace and return to the XTI file view"
            className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors"
          >
            <X className="w-3 h-3" /> Close live view
          </button>
        </div>
        {error && (status === 'error' || status === 'exited') && (
          <p className="text-xs text-[#f87171] mt-2">{error}</p>
        )}
      </div>

      <div className="grid grid-cols-[110px_240px_130px_1fr_1fr] bg-[#161a26] border-b border-[#1e2230] sticky top-0 z-10">
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider">Type</div>
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">ETSI Instruction</div>
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">Timestamp</div>
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">APDU Command</div>
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">APDU Response</div>
      </div>

      <div ref={scrollRef} onScroll={handleScroll} className="flex-1 overflow-auto">
        {lines.length === 0 && (
          <div className="flex items-center justify-center py-16 text-[#4a5068] text-sm">
            {status === 'streaming' || status === 'connecting'
              ? 'Waiting for output from simtrace2-napcom…'
              : 'No live data.'}
          </div>
        )}
        {filtered.map((line, idx) => {
          const isOpen = expanded.has(line.id);
          const cell = isOpen ? 'break-all' : 'truncate';
          const isFragment = line.type === 'FRAGMENT';
          return (
            <div key={line.id}>
              <div
                onClick={() => toggleRow(line.id)}
                className={`grid grid-cols-[110px_240px_130px_1fr_1fr] border-b border-[#171b27] transition-colors hover:bg-[#1a1e2c] cursor-pointer group ${
                  idx % 2 === 0 ? 'bg-[#0d1019]' : 'bg-[#0f1320]'
                } ${isOpen ? 'bg-[#141926]' : ''}`}
              >
                <div className="px-3 py-1 flex items-center gap-1 flex-wrap">
                  <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider ${TYPE_BADGES[line.type]}`}>
                    {TYPE_LABELS[line.type]}
                  </span>
                  <LineMarker line={line} />
                </div>
                <div className="px-3 py-1 text-xs text-[#c0c4d4] border-l border-[#171b27] flex items-start gap-2 min-w-0" title={line.instructionName}>
                  <span className="text-[#4a5068] text-[12px] font-mono shrink-0 opacity-0 group-hover:opacity-100 transition-opacity">
                    {String(line.id + 1).padStart(3, '0')}
                  </span>
                  {line.type === 'INFO' ? (
                    <span className={`italic text-[#8b92a8] ${isOpen ? 'wrap-break-word' : 'truncate'}`}>{line.raw}</span>
                  ) : (
                    <span className={`${isOpen ? 'wrap-break-word' : 'truncate'} ${isFragment ? 'text-[#f87171]' : ''}`}>{line.instructionName}</span>
                  )}
                </div>
                <div className="px-3 py-1 text-xs text-[#94a3b8] font-mono truncate border-l border-[#171b27]" title={line.time}>
                  {line.time}
                </div>
                <div
                  className={`px-3 py-1 text-xs font-mono border-l border-[#171b27] flex items-start gap-1 min-w-0 ${isFragment ? 'text-[#f87171]/80' : 'text-[#5eead4]'}`}
                  title={line.commandHex}
                >
                  <span className={cell}>{line.commandHex || '—'}</span>
                  <CopyButton text={line.commandHex.replace(/\s*\|\s*/g, '')} />
                </div>
                <div
                  className="px-3 py-1 text-xs text-[#fbbf24] font-mono border-l border-[#171b27] flex items-start gap-1 min-w-0"
                  title={line.responseHex}
                >
                  <span className={cell}>{line.responseHex || '—'}</span>
                  <CopyButton text={line.responseHex} />
                </div>
              </div>
              {isOpen && line.note && (
                <div className={`px-4 py-2 border-b border-[#171b27] bg-[#12151f] flex items-start gap-2 text-xs ${isFragment ? 'text-[#fca5a5]' : 'text-[#a3e635]'}`}>
                  {isFragment ? <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" /> : <Wrench className="w-3.5 h-3.5 shrink-0 mt-0.5" />}
                  <div className="min-w-0">
                    <p>{line.note}</p>
                    {line.fragmentCount > 1 && (
                      <pre className="mt-1 text-[11px] font-mono text-[#6b7290] whitespace-pre-wrap break-all">{line.raw}</pre>
                    )}
                  </div>
                </div>
              )}
            </div>
          );
        })}
        {filtered.length === 0 && lines.length > 0 && (
          <div className="flex items-center justify-center py-16 text-[#4a5068] text-sm">No line matches your filter</div>
        )}
      </div>
    </div>
  );
}
