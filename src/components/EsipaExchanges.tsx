/**
 * The ESipa exchanges tab (PLAN.md §4.4): comXplorer's IPAd compact list fed
 * live by the proxy bridge — one line per exchange (request → response),
 * unfolded on demand into the Facts chips and the two decoded payloads, with
 * the Session overview's search field and Detailed | Compact toggle, the
 * function filter chips, the eIM / SM-DP+ pills, the errors / 204 / pending
 * chips, Expand all / Collapse all, the expected-workflow comparison and
 * Clear. The card, chip, pill, badge and grid parts come from
 * IpadOverview.tsx; the IPAd log is replaced by the bridge's records.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Radio, Search, LayoutList, Rows3, ChevronRight, ChevronsDownUp, ChevronsUpDown, ListChecks, Check, X, AlertTriangle, Trash2, Loader2 } from 'lucide-react';
import { IpadPayloadView } from './IpadPayloadView';
import { CopyButton } from './CopyButton';
import { formatDuration } from '../utils/traceTime';
import { useSideFile } from '../utils/sideFiles';
import { decodeHttpBody, payloadFlags, serverOf, serverBookOf, alignWorkflow, observedFromExchanges, SERVER_LABELS, type DecodedBody, type EsipaServer, type Flag, type WorkflowCheck } from '../utils/esipaDecode';
import { exchangeResult, clockOf, roundTripMs, headerOf, frontTlsText, serverTlsText, hostOf, pathOf, byteCountText, explainMitmError, type Exchange, type Result, type ResultTone } from '../utils/flowModel';
import { rplmnOf, type ChannelLink } from '../utils/dnsCorrelation';

const TONE_STYLES: Record<ResultTone, string> = {
  ok: 'bg-[#0d2818] text-[#4ade80] border-[#1a4028]',
  ko: 'bg-[#2a0f12] text-[#f87171] border-[#452023]',
  warn: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]',
  neutral: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};

const SERVER_STYLES: Record<EsipaServer, string> = {
  eim: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]',
  smdp: 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]',
};

const ESIPA_BADGE = 'bg-[#161a26] text-[#c8ccd8] border-[#2a3040]';


function KindBadge({ label, className }: { label: string; className: string }) {
  return <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider shrink-0 ${className}`}>{label}</span>;
}

function ServerPill({ server }: { server: EsipaServer }) {
  return <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border shrink-0 ${SERVER_STYLES[server]}`}>{SERVER_LABELS[server]}</span>;
}

function Tone({ text, tone, title }: { text: string; tone: ResultTone; title?: string }) {
  return (
    <span className={`inline-block max-w-full truncate text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[tone]}`} title={title ?? text}>
      {text}
    </span>
  );
}

function Chip({ label, value, accent, title, copy }: { label: string; value: string; accent?: string; title?: string; copy?: boolean }) {
  return (
    <div className="flex items-center gap-1.5 px-2.5 py-1 bg-[#161a26] rounded-lg border border-[#252a3a] text-xs group" title={title}>
      <span className="text-[#6b7290]">{label}</span>
      <span className={`font-medium font-mono break-all ${accent ?? 'text-[#c8ccd8]'}`}>{value}</span>
      {copy && <CopyButton text={value} />}
    </div>
  );
}

function Facts({ facts }: { facts: { label: string; value: string; accent?: string; title?: string; copy?: boolean }[] }) {
  return (
    <div className="flex flex-wrap gap-2">
      {facts.map(f => (
        <Chip key={f.label} label={f.label} value={f.value} accent={f.accent} title={f.title} copy={f.copy} />
      ))}
    </div>
  );
}

function CardFrame({ title, badges, children }: { title: string; badges?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-2.5 flex flex-wrap items-center gap-2 border-b border-[#1e2230]">
        <span className="text-sm font-semibold text-[#e4e6ed]">{title}</span>
        {badges}
      </div>
      <div className="px-4 py-3 space-y-3">{children}</div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// One exchange, decoded

export interface EsipaRow {
  x: Exchange;
  key: string;
  server: EsipaServer;
  sent: DecodedBody | null;
  received: DecodedBody | null;
  result: Result;
  flags: Flag[];
  /** The emulator's channel behind the connection, when the CAT bridge told. */
  link: ChannelLink | null;
  /** "GetEimPackageRequest", for the function chips and the search. */
  sentName: string;
  receivedName: string;
  answerText: string;
  begin: string;
  end: string;
  durationMs: number | undefined;
  searchText: string;
}

/** The emulator's channel behind an exchange, by the X-Client-Port nginx recorded (the socket's local port). */
const linkOf = (x: Exchange, links?: Map<number, ChannelLink>) => { const port = Number(x.request?.front?.['x-client-port'] ?? x.error?.front?.['x-client-port']); return port && links ? links.get(port) ?? null : null; };

function describe(x: Exchange, server: EsipaServer, links?: Map<number, ChannelLink>, expectedPlmn?: string): EsipaRow {
  const sent = decodeHttpBody(x.request, server, 'sent');
  const received = decodeHttpBody(x.response, server, 'received');
  const result = exchangeResult(x);
  const flags = payloadFlags(sent, received);
  const link = linkOf(x, links);
  if (link?.rewritten) flags.push({ text: 'rewritten', tone: 'warn', title: `The emulator rewrote the destination of BIP channel ${link.channelId} ([policy] destination): the eUICC asked for another address` });
  const rplmn = sent?.kind === 'asn1' && /GetEimPackageRequest/.test(sent.pdu.name) ? rplmnOf(sent.pdu.result.nodes) : '';
  if (rplmn) flags.push(expectedPlmn ? (rplmn === expectedPlmn ? { text: `rPLMN ${rplmn}`, tone: 'ok', title: 'rPLMN of the GetEimPackageRequest equals network.ini\'s PLMN (M3b acceptance)' } : { text: `rPLMN ${rplmn} ≠ ${expectedPlmn}`, tone: 'warn', title: 'The last registered PLMN the eUICC reports is not the one the emulator announces in PLI and Location status' }) : { text: `rPLMN ${rplmn}`, tone: 'neutral', title: 'The last registered PLMN the eUICC reports' });
  const jsonName = jsonFunctionOf(x) ? `JSON ${jsonFunctionOf(x)}` : 'JSON';
  const sentName = sent?.kind === 'asn1' ? sent.pdu.name : sent?.kind === 'json' ? jsonName : sent?.kind === 'text' ? 'text' : sent?.kind === 'truncated' ? 'large body' : '—';
  const receivedName = received?.kind === 'asn1' ? received.pdu.name : received?.kind === 'json' ? jsonName : received?.kind === 'text' ? 'text' : received?.kind === 'truncated' ? 'large body' : '';
  const answerText = receivedName || (x.response?.status === 204 ? 'HTTP 204 No Content' : x.error ? (x.error.origin === 'nginx' ? `HTTP ${x.error.status} from nginx` : 'mitmproxy error') : x.response ? `HTTP ${x.response.status}` : '— waiting for the eIM');
  const begin = clockOf(x.request?.tStart ?? x.request?.ts);
  const end = clockOf(x.response?.tEnd ?? x.response?.ts ?? x.error?.ts);
  const detail = (b: DecodedBody | null) => (b?.kind === 'asn1' ? b.pdu.detail : '');
  return {
    x, key: x.flowId, server, sent, received, result, flags, sentName, receivedName, answerText, begin, end, link,
    durationMs: roundTripMs(x),
    searchText: [SERVER_LABELS[server], hostOf(x), pathOf(x), sentName, detail(sent), receivedName, detail(received), answerText, result.text, begin, end, `http ${x.response?.status ?? ''}`, x.error?.error, x.request?.front?.['x-tls-sni']].filter(Boolean).join(' ').toLowerCase(),
  };
}

/** JSON re-indented with two spaces; the text as it came when it is not JSON after all. */
function prettyJson(text: string): string {
  try { return JSON.stringify(JSON.parse(text), null, 2); } catch { return text; }
}

/** The ESipa function of the JSON binding, from the path (/gsma/rsp2/esipa/<function>). */
const jsonFunctionOf = (x: Exchange) => /\/esipa\/([^/?]+)/.exec(pathOf(x))?.[1] ?? '';

function PayloadBlock({ title, body, bodyFile, onFetch }: { title: string; body: DecodedBody | null; bodyFile?: string | null; onFetch?: () => void }) {
  if (!body) return null;
  if (body.kind === 'asn1') return <IpadPayloadView title={`${title} — ${body.pdu.name}`} note={body.pdu.detail} rootType={body.pdu.rootType} hex={body.hex} result={body.pdu.result} />;
  if (body.kind === 'truncated') {
    return (
      <div className="bg-[#12151f] rounded-lg border border-[#1e2230] px-3 py-2 text-xs text-[#8b92a8] flex items-center gap-2">
        <Loader2 className="w-3.5 h-3.5 animate-spin text-[#3b82f6]" />
        {title} — {byteCountText(body.size)} — fetching…
        {onFetch && <button onClick={onFetch} className="text-[#93c5fd] hover:underline">fetch again</button>}
        {bodyFile && <span className="text-[#4a5068] truncate" title={bodyFile}>{bodyFile}</span>}
      </div>
    );
  }
  // The JSON binding pane (PLAN §4.4, M4): the body pretty-printed, the ESipa function named from the path.
  const pretty = body.kind === 'json' ? prettyJson(body.text) : body.text;
  return (
    <div className="bg-[#12151f] rounded-lg border border-[#1e2230] overflow-hidden">
      <div className="px-3 py-2 flex items-center gap-2 border-b border-[#1e2230] text-xs">
        <span className="font-semibold text-[#e4e6ed]">{title}</span>
        {body.kind === 'json' && <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider bg-[#0d2825] text-[#5eead4] border-[#1a4a42]">JSON BINDING</span>}
        <span className="text-[#6b7290]">{body.contentType ?? 'no Content-Type'}{body.kind === 'json' ? ` · ${byteCountText(body.text.length)}` : ''}</span>
        <span className="ml-auto"><CopyButton text={body.text} /></span>
      </div>
      <pre className="px-3 py-2 text-[11px] font-mono text-[#c8ccd8] whitespace-pre-wrap break-all max-h-80 overflow-auto">{pretty}</pre>
    </div>
  );
}

function EsipaCard({ row }: { row: EsipaRow }) {
  const { x, server } = row;
  const req = x.request;
  const facts = [
    { label: 'Host', value: hostOf(x) || '—', accent: 'text-[#5eead4]' },
    { label: 'Path', value: pathOf(x) || '—' },
    { label: 'Sent at', value: row.begin || '—' },
    { label: 'Answered at', value: row.end || '—' },
    { label: 'Round trip', value: formatDuration(row.durationMs) },
    { label: 'Sent', value: req ? byteCountText(req.size) : '—' },
    { label: 'Received', value: x.response ? (x.response.status === 204 ? 'no content' : byteCountText(x.response.size)) : '—' },
    ...(x.response ? [{ label: 'HTTP', value: `${x.response.status}${x.response.reason ? ` ${x.response.reason}` : ''}` }] : []),
    ...(req?.contentType ? [{ label: 'Content-Type', value: req.contentType }] : []),
    ...(headerOf(req, 'x-admin-protocol') ? [{ label: 'X-Admin-Protocol', value: headerOf(req, 'x-admin-protocol')! }] : []),
    ...(headerOf(req, 'user-agent') ? [{ label: 'User-Agent', value: headerOf(req, 'user-agent')! }] : []),
    ...(frontTlsText(req) ? [{ label: 'TLS eUICC side', value: frontTlsText(req), title: 'Leg A: what nginx negotiated with the eUICC (X-TLS-* headers)' }] : []),
    ...(serverTlsText(x) ? [{ label: 'TLS eIM side', value: serverTlsText(x), title: 'Leg B: what mitmproxy negotiated with the eIM (on the response record)' }] : []),
    ...(req?.front?.['x-client-port'] ? [{ label: 'BIP channel', value: row.link ? `${row.link.channelId} · local port ${req.front['x-client-port']}${row.link.rewritten ? ` · rewritten to ${row.link.host}:${row.link.port}` : ''}` : `client port ${req.front['x-client-port']}`, title: 'The emulator channel (and the local port of its socket) behind this connection — joins the APDU plane' }] : []),
    { label: 'Origin', value: x.origin === 'pending' ? '—' : x.origin, title: 'Who produced the answer: the eIM, nginx (mitmdump unreachable) or mitmproxy (eIM unreachable or refused)' },
    { label: 'Flow', value: x.flowId.substring(0, 8), title: x.flowId, copy: true },
  ];
  return (
    <CardFrame
      title={`ESipa exchange ${row.sentName}`}
      badges={
        <>
          <ServerPill server={server} />
          <Tone {...row.result} />
          {row.flags.map(f => (
            <Tone key={f.text} text={f.text} tone={f.tone} title={f.title} />
          ))}
        </>
      }
    >
      <Facts facts={facts} />
      <PayloadBlock title={`Sent to the ${SERVER_LABELS[server]}`} body={row.sent} bodyFile={req?.bodyFile} />
      {row.received ? (
        <PayloadBlock title={`Received from the ${SERVER_LABELS[server]}`} body={row.received} bodyFile={x.response?.bodyFile} />
      ) : (
        <p className="text-xs text-[#8b92a8]">
          {x.response?.status === 204
            ? `The ${SERVER_LABELS[server]} answered HTTP/1.1 204 No Content — notification acknowledged, no payload.`
            : x.error
              ? (x.error.origin === 'nginx' ? x.error.error : explainMitmError(x.error.error))
              : x.response
                ? `HTTP ${x.response.status} with no body.`
                : 'No answer yet — waiting for the eIM.'}
        </p>
      )}
    </CardFrame>
  );
}

// ---------------------------------------------------------------------------
// The compact list (IpadOverview's grid)

const COMPACT_GRID = 'grid grid-cols-[22px_150px_minmax(0,1fr)_100px_100px_84px_170px]';

function MainInfo({ row }: { row: EsipaRow }) {
  const detail = (b: DecodedBody | null) => (b?.kind === 'asn1' && b.pdu.detail ? b.pdu.detail : '');
  return (
    <span className="flex flex-nowrap items-center gap-x-2 min-w-0 overflow-hidden">
      <ServerPill server={row.server} />
      <span className="font-medium text-[#c8ccd8]">{row.sentName}</span>
      {detail(row.sent) && <span className="text-[#6b7290]">({detail(row.sent)})</span>}
      <span className="text-[#4a5068]">→</span>
      <span className={`font-medium ${row.received ? 'text-[#c8ccd8]' : 'text-[#8b92a8]'}`}>{row.answerText}</span>
      {detail(row.received) && <span className="text-[#6b7290]">({detail(row.received)})</span>}
      <span className="text-[#4a5068]">
        {row.x.request ? byteCountText(row.x.request.size) : '—'} → {row.x.response ? byteCountText(row.x.response.size) : '—'}
      </span>
    </span>
  );
}

function CompactList({ rows, expanded, onToggle, scrollKey, onScrolled }: { rows: EsipaRow[]; expanded: Set<string>; onToggle: (key: string) => void; scrollKey: string | null; onScrolled: () => void }) {
  const listRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!scrollKey) return;
    const row = listRef.current?.querySelector(`[data-event-key="${CSS.escape(scrollKey)}"]`);
    row?.scrollIntoView({ block: 'center' });
    onScrolled();
  }, [scrollKey, onScrolled]);

  return (
    <div ref={listRef} className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="overflow-x-auto">
        <div className="min-w-[760px]">
          <div className={`${COMPACT_GRID} bg-[#161a26] text-[#6b7290] text-xs`}>
            <div />
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Event</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Main information</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Begin</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">End</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Duration</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Result</div>
          </div>
          {rows.map(row => {
            const isOpen = expanded.has(row.key);
            const pending = row.x.origin === 'pending';
            return (
              <div key={row.key} data-event-key={row.key} className="border-t border-[#171b27]">
                <div
                  onClick={() => onToggle(row.key)}
                  className={`${COMPACT_GRID} items-center text-xs cursor-pointer transition-colors ${isOpen ? 'bg-[#141926]' : 'hover:bg-[#12151f]'}`}
                  title={isOpen ? 'Fold this exchange' : 'Unfold this exchange for every detail'}
                >
                  <div className="pl-1.5 py-1.5">
                    <ChevronRight className={`w-3.5 h-3.5 text-[#6b7290] transition-transform ${isOpen ? 'rotate-90' : ''}`} />
                  </div>
                  <div className="pl-2 pr-1 py-1.5 flex items-center gap-1.5 min-w-0">
                    <KindBadge label="ESIPA" className={ESIPA_BADGE} />
                    {pending && <span className="inline-block w-2 h-2 rounded-full bg-[#fbbf24] animate-pulse shrink-0" title="Waiting for the eIM" />}
                  </div>
                  <div className="px-2 py-1.5 min-w-0 text-[11px] truncate whitespace-nowrap">
                    <MainInfo row={row} />
                  </div>
                  <div className="px-2 py-1.5 font-mono text-[11px] text-[#94a3b8] truncate" title={row.begin}>{row.begin || '—'}</div>
                  <div className="px-2 py-1.5 font-mono text-[11px] text-[#94a3b8] truncate" title={row.end}>{row.end || '—'}</div>
                  <div className="px-2 py-1.5 font-mono text-[11px] text-[#c8ccd8] truncate">{row.durationMs !== undefined ? formatDuration(row.durationMs) : '—'}</div>
                  <div className="px-2 py-1.5 min-w-0 flex items-center gap-1.5">
                    <Tone {...row.result} />
                    {row.flags.map(flag => (
                      <span key={flag.text} className={`shrink-0 text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[flag.tone]}`} title={flag.title}>
                        {flag.text}
                      </span>
                    ))}
                  </div>
                </div>
                {isOpen && (
                  <div className="px-3 pb-3 pt-1 bg-[#0b0e17]/60">
                    <EsipaCard row={row} />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Expected workflow

function WorkflowPanel({ check, mode, onMode, onShow }: { check: WorkflowCheck | null; mode: 'indirect' | 'direct'; onMode: (m: 'indirect' | 'direct') => void; onShow: (key: string) => void }) {
  const complete = check ? check.seen === check.steps.length && check.unexpected.length === 0 : false;
  const tone: ResultTone = !check ? 'neutral' : complete ? 'ok' : check.seen === 0 ? 'ko' : 'warn';
  const steps = check?.steps ?? [];
  return (
    <details className="group bg-[#12151f] rounded-xl border border-[#1e2230]">
      <summary className="cursor-pointer list-none px-4 py-2.5 flex flex-wrap items-center gap-2 text-xs select-none">
        <ChevronRight className="w-3.5 h-3.5 text-[#6b7290] transition-transform group-open:rotate-90" />
        <ListChecks className="w-4 h-4 text-[#3b82f6]" />
        <span className="text-sm font-bold text-[#e4e6ed]">Expected {mode.toUpperCase()} workflow</span>
        <Tone text={check ? `${check.seen} of ${check.steps.length} step(s) seen in order` : 'no exchange yet'} tone={tone} />
        {check && check.unexpected.length > 0 && <Tone text={`${check.unexpected.length} unexpected`} tone="warn" />}
        <span className="flex rounded-lg border border-[#252a3a] overflow-hidden shrink-0 ml-1" onClick={e => e.preventDefault()}>
          {(['indirect', 'direct'] as const).map((m, i) => (
            <button
              key={m}
              onClick={e => { e.preventDefault(); onMode(m); }}
              className={`text-[11px] px-3 py-1 transition-colors ${i ? 'border-l border-[#252a3a]' : ''} ${mode === m ? 'bg-[#3b82f6]/10 text-[#93c5fd]' : 'bg-[#161a26] text-[#4a5068] hover:text-[#8b92a8]'}`}
              title={m === 'indirect' ? 'eIM polling, eUICC package, profile download through the eIM, notification' : 'eIM polling, then the SM-DP+ directly through the same proxy'}
            >
              {m === 'indirect' ? 'Indirect' : 'Direct'}
            </button>
          ))}
        </span>
        <span className="text-[#4a5068]">— TLS handshakes, ESipa messages and 204 answers, aligned with the observed sequence</span>
      </summary>
      <div className="px-4 pb-3 grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-0.5">
        {steps.map((s, i) => (
          <div
            key={i}
            onClick={() => s.matched && onShow(s.matched.eventKey)}
            className={`flex items-center gap-2 text-xs py-0.5 ${s.matched ? 'cursor-pointer hover:bg-[#161a26] rounded-sm' : ''}`}
            title={s.matched ? 'Show the exchange' : 'This step was not seen yet'}
          >
            <span className="w-6 text-right text-[#4a5068]">{i + 1}</span>
            {s.matched ? <Check className="w-3.5 h-3.5 text-[#4ade80] shrink-0" /> : <X className="w-3.5 h-3.5 text-[#f87171] shrink-0" />}
            <span className="font-mono text-[#94a3b8] w-[92px] shrink-0">{s.matched?.time ?? '—'}</span>
            <span className={s.matched ? 'text-[#c8ccd8]' : 'text-[#f87171]'}>
              {s.label}
              {s.matched?.observed && <span className="text-[#6b7290]"> ({s.matched.observed})</span>}
            </span>
          </div>
        ))}
      </div>
      {check && check.unexpected.length > 0 && (
        <div className="px-4 pb-3">
          <p className="text-[11px] text-[#fbbf24] uppercase tracking-wider font-semibold mb-1">Not in the expected workflow</p>
          {check.unexpected.map((u, i) => (
            <div key={i} onClick={() => onShow(u.eventKey)} className="flex items-center gap-2 text-xs py-0.5 cursor-pointer hover:bg-[#161a26] rounded-sm" title="Show the exchange">
              <AlertTriangle className="w-3.5 h-3.5 text-[#fbbf24] shrink-0" />
              <span className="font-mono text-[#94a3b8] w-[92px] shrink-0">{u.time || '—'}</span>
              <span className="text-[#fcd34d]">{u.label}</span>
            </div>
          ))}
        </div>
      )}
    </details>
  );
}

// ---------------------------------------------------------------------------
// The tab

const WORKFLOW_MODE_KEY = 'esipaxplorer.workflowMode';

type QuickFilter = 'errors' | '204' | 'pending';

export interface EsipaExchangesProps {
  flows: Exchange[];
  /** True while the proxy is up: the empty state's icon pulses. */
  proxyUp: boolean;
  /** The last TCP channel bypassed the proxy (DNS correlation, M2/M3): named in the empty state. */
  bypassNote?: string;
  /** The offline session loaded, for the header ('' live). */
  sessionLabel?: string;
  /** The emulator's channels by local port (CAT bridge): the BIP channel fact and the `rewritten` pill. */
  links?: Map<number, ChannelLink>;
  /** network.ini's PLMN as "001-01": the rPLMN of a GetEimPackageRequest is checked against it. */
  expectedPlmn?: string;
  onClear: () => void;
}

export function EsipaExchanges({ flows, proxyUp, bypassNote, sessionLabel, links, expectedPlmn, onClear }: EsipaExchangesProps) {
  const servers = useSideFile('servers.ini');
  const book = useMemo(() => serverBookOf(servers.text), [servers.text]);
  const [filter, setFilter] = useState('');
  const [density, setDensity] = useState<'detailed' | 'compact'>('compact');
  const [hiddenFunctions, setHiddenFunctions] = useState<Set<string>>(new Set());
  const [hiddenServers, setHiddenServers] = useState<Set<EsipaServer>>(new Set());
  const [quick, setQuick] = useState<Set<QuickFilter>>(new Set());
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [scrollKey, setScrollKey] = useState<string | null>(null);
  const [mode, setMode] = useState<'indirect' | 'direct'>(() => {
    try { return localStorage.getItem(WORKFLOW_MODE_KEY) === 'direct' ? 'direct' : 'indirect'; } catch { return 'indirect'; }
  });

  const rows = useMemo(() => flows.map(x => describe(x, serverOf(hostOf(x), book), links, expectedPlmn)), [flows, book, links, expectedPlmn]);

  const functions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of rows) counts.set(r.sentName, (counts.get(r.sentName) ?? 0) + 1);
    return [...counts.entries()];
  }, [rows]);
  const serverCounts = useMemo(() => ({ eim: rows.filter(r => r.server === 'eim').length, smdp: rows.filter(r => r.server === 'smdp').length }), [rows]);
  const quickCounts = useMemo(() => ({
    errors: rows.filter(r => r.result.tone === 'ko' || r.flags.some(f => f.tone === 'ko')).length,
    '204': rows.filter(r => r.x.response?.status === 204).length,
    pending: rows.filter(r => r.x.origin === 'pending').length,
  }), [rows]);

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return rows.filter(r => {
      if (hiddenFunctions.has(r.sentName) || hiddenServers.has(r.server)) return false;
      if (quick.size) {
        const hit = (quick.has('errors') && (r.result.tone === 'ko' || r.flags.some(f => f.tone === 'ko'))) || (quick.has('204') && r.x.response?.status === 204) || (quick.has('pending') && r.x.origin === 'pending');
        if (!hit) return false;
      }
      return !q || r.searchText.includes(q);
    });
  }, [rows, filter, hiddenFunctions, hiddenServers, quick]);

  const workflow = useMemo(() => {
    if (rows.length === 0) return null;
    return alignWorkflow(mode, observedFromExchanges(rows.map(r => ({ x: r.x, server: r.server, sent: r.sent, received: r.received, time: r.begin, endTime: r.end }))));
  }, [rows, mode]);

  const changeMode = (m: 'indirect' | 'direct') => {
    setMode(m);
    try { localStorage.setItem(WORKFLOW_MODE_KEY, m); } catch { /* private mode */ }
  };

  const toggle = <T,>(set: React.Dispatch<React.SetStateAction<Set<T>>>, value: T) =>
    set(prev => {
      const next = new Set(prev);
      if (!next.delete(value)) next.add(value);
      return next;
    });

  const toggleExpanded = (key: string) => toggle(setExpanded, key);
  const clearScroll = useCallback(() => setScrollKey(null), []);
  const showEvent = (key: string) => {
    setExpanded(prev => new Set(prev).add(key));
    setScrollKey(key);
  };
  const showCompact = () => { setDensity('compact'); setExpanded(new Set()); };
  const expandAll = () => setExpanded(new Set(visible.map(r => r.key)));
  const collapseAll = () => setExpanded(new Set());

  const chip = (active: boolean, onClick: () => void, label: React.ReactNode, title?: string) => (
    <button onClick={onClick} title={title} className={`text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors ${active ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]' : 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]'}`}>
      {label}
    </button>
  );

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230] space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[#4a5068]" />
            <input
              type="text"
              placeholder="Filter exchanges (function, host, path, time, HTTP code…)"
              value={filter}
              onChange={e => setFilter(e.target.value)}
              className="w-full pl-10 pr-4 py-2.5 bg-[#161a26] border border-[#252a3a] rounded-lg text-sm text-[#c8ccd8] placeholder:text-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors"
            />
          </div>
          <div className="flex rounded-lg border border-[#252a3a] overflow-hidden shrink-0">
            <button
              onClick={() => setDensity('detailed')}
              title="Every exchange as a full card with its facts and both payloads"
              className={`flex items-center gap-1.5 text-[11px] px-3 py-2 transition-colors ${density === 'detailed' ? 'bg-[#3b82f6]/10 text-[#93c5fd]' : 'bg-[#161a26] text-[#4a5068] hover:text-[#8b92a8]'}`}
            >
              <LayoutList className="w-3.5 h-3.5" />
              Detailed
            </button>
            <button
              onClick={showCompact}
              title="One line per exchange — server, function, begin, end, duration, result; click a line to unfold it"
              className={`flex items-center gap-1.5 text-[11px] px-3 py-2 border-l border-[#252a3a] transition-colors ${density === 'compact' ? 'bg-[#3b82f6]/10 text-[#93c5fd]' : 'bg-[#161a26] text-[#4a5068] hover:text-[#8b92a8]'}`}
            >
              <Rows3 className="w-3.5 h-3.5" />
              Compact
            </button>
          </div>
          <button onClick={expandAll} disabled={visible.length === 0} className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4] transition-colors disabled:opacity-40 disabled:cursor-not-allowed" title="Unfold every exchange shown">
            <ChevronsUpDown className="w-3.5 h-3.5" />
            Expand all
          </button>
          <button onClick={collapseAll} disabled={expanded.size === 0} className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4] transition-colors disabled:opacity-40 disabled:cursor-not-allowed" title="Fold every exchange">
            <ChevronsDownUp className="w-3.5 h-3.5" />
            Collapse all
          </button>
          <button onClick={onClear} disabled={flows.length === 0 || !!sessionLabel} className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#f87171] transition-colors disabled:opacity-40 disabled:cursor-not-allowed" title={sessionLabel ? 'Close the loaded session first' : 'Empty the list (the session folder keeps every record)'}>
            <Trash2 className="w-3.5 h-3.5" />
            Clear
          </button>
          {rows.length > 0 && (
            <span className="text-xs text-[#6b7290]">
              {rows.length} exchange(s){rows[0].begin ? ` · ${rows[0].begin} → ${rows[rows.length - 1].end || rows[rows.length - 1].begin}` : ''}
            </span>
          )}
        </div>
        {rows.length > 0 && (
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex flex-wrap gap-1.5">
              {(['eim', 'smdp'] as EsipaServer[]).filter(s => serverCounts[s] > 0).map(s =>
                chip(!hiddenServers.has(s), () => toggle(setHiddenServers, s), <>{SERVER_LABELS[s]} <span className="opacity-60">{serverCounts[s]}</span></>, `${serverCounts[s]} exchange(s) with the ${SERVER_LABELS[s]}`)
              )}
              {functions.map(([name, count]) => (
                <span key={name}>{chip(!hiddenFunctions.has(name), () => toggle(setHiddenFunctions, name), <>{name} <span className="opacity-60">{count}</span></>, `${count} exchange(s)`)}</span>
              ))}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(['errors', '204', 'pending'] as QuickFilter[]).map(q => (
                <span key={q}>{chip(quick.has(q), () => toggle(setQuick, q), <>{q} <span className="opacity-60">{quickCounts[q]}</span></>, q === 'errors' ? 'Only the exchanges that failed (HTTP error, nginx, mitmproxy, ESipa error)' : q === '204' ? 'Only the notifications acknowledged with 204' : 'Only the requests still waiting for the eIM')}</span>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="flex-1 overflow-auto p-4 space-y-4">
        {rows.length === 0 ? (
          <div className="flex items-center justify-center py-16">
            <div className="text-center max-w-md">
              <Radio className={`w-16 h-16 mx-auto mb-4 text-[#252a3a] ${proxyUp ? 'animate-pulse' : ''}`} strokeWidth={1.5} />
              <p className="text-[#5a6078] text-lg font-medium">No ESipa exchange yet</p>
              <p className="text-[#3a4058] text-sm mt-2">{bypassNote ?? 'Start the proxy and connect the eUICC — the first GetEimPackageRequest appears here by itself'}</p>
            </div>
          </div>
        ) : (
          <>
            <WorkflowPanel check={workflow} mode={mode} onMode={changeMode} onShow={showEvent} />
            <section>
              <div className="flex items-center gap-2 mb-3">
                <Radio className="w-4 h-4 text-[#3b82f6]" />
                <h2 className="text-sm font-bold text-[#e4e6ed]">All exchanges ranked by time</h2>
                <span className="text-xs text-[#4a5068] bg-[#161a26] px-2 py-0.5 rounded-full border border-[#252a3a]">{visible.length}</span>
                <span className="text-xs text-[#4a5068]">click a line to unfold it — payloads are decoded against the SGP.32 schema</span>
              </div>
              {visible.length === 0 ? (
                <p className="text-xs text-[#4a5068] pl-6">No exchange matches{hiddenFunctions.size + hiddenServers.size + quick.size > 0 ? ' (some chips are toggled off)' : ''}.</p>
              ) : density === 'compact' ? (
                <CompactList rows={visible} expanded={expanded} onToggle={toggleExpanded} scrollKey={scrollKey} onScrolled={clearScroll} />
              ) : (
                <div className="space-y-3">
                  {visible.map(row => (
                    <div key={row.key} data-event-key={row.key}>
                      <EsipaCard row={row} />
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}
      </div>
    </div>
  );
}
