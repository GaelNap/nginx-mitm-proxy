/**
 * The TLS & HTTP list of the Proxy tab (PLAN.md §4.4, §4.1): one card per
 * TCP connection — leg A facts from nginx's access log, leg B facts from the
 * addon, the served (MITM) chain and the real eIM chain decoded side by side
 * with the PKIX registry and checked by tone pills, the headers of every
 * message with client → server / server → client badges, and a red TLS flag
 * quoting nginx's error line when the handshake failed.
 */
import { useEffect, useMemo, useState } from 'react';
import { ChevronRight, Lock, ShieldCheck, ShieldAlert, ArrowRight, ArrowLeft } from 'lucide-react';
import { CopyButton } from './CopyButton';
import { IpadPayloadView } from './IpadPayloadView';
import { esipaDecoder } from '../utils/esipaRegistry';
import { summarizeCertificateWithHash, checkLeaf, base64ToBytes, type X509Summary, type CertCheck } from '../utils/x509Summary';
import { idleText, explainHandshakeFailure, type TcpConnection } from '../utils/connectionModel';
import { exchangeResult, clockOf, roundTripMs, byteCountText, type FlowRecord, type ResultTone } from '../utils/flowModel';

const TONE_STYLES: Record<ResultTone, string> = {
  ok: 'bg-[#0d2818] text-[#4ade80] border-[#1a4028]',
  ko: 'bg-[#2a0f12] text-[#f87171] border-[#452023]',
  warn: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]',
  neutral: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};
const DIRECTION_STYLES = {
  sent: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]',
  received: 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]',
};

const clock = (ms: number) => clockOf(ms / 1000);

function Tone({ text, tone, title }: { text: string; tone: ResultTone; title?: string }) {
  return <span className={`inline-block max-w-full truncate text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[tone]}`} title={title ?? text}>{text}</span>;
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

function Section({ title, note, children }: { title: string; note?: string; children: React.ReactNode }) {
  return (
    <div className="bg-[#12151f] rounded-lg border border-[#1e2230] overflow-hidden">
      <div className="px-3 py-1.5 flex items-center gap-2 border-b border-[#1e2230] text-[11px]">
        <span className="font-semibold text-[#e4e6ed]">{title}</span>
        {note && <span className="text-[#6b7290] truncate" title={note}>{note}</span>}
      </div>
      <div className="px-3 py-2 space-y-2">{children}</div>
    </div>
  );
}

/** One certificate: subject, issuer, validity, SAN and the checks; "Tree" unfolds the PKIX decode. */
function CertificateCard({ b64, index, fqdn, anchor, isLeaf }: { b64: string; index: number; fqdn: string; anchor: X509Summary | null; isLeaf: boolean }) {
  const [summary, setSummary] = useState<X509Summary | null>(null);
  const [tree, setTree] = useState(false);
  const der = useMemo(() => base64ToBytes(b64), [b64]);
  useEffect(() => { let live = true; void summarizeCertificateWithHash(der).then(s => { if (live) setSummary(s); }); return () => { live = false; }; }, [der]);
  const decoded = useMemo(() => (tree ? esipaDecoder.decode(Array.from(der), 'Certificate') : null), [tree, der]);
  const hex = useMemo(() => Array.from(der, b => b.toString(16).padStart(2, '0').toUpperCase()).join(''), [der]);
  if (!summary) return <div className="text-[11px] text-[#4a5068]">decoding…</div>;
  const checks: CertCheck[] = isLeaf ? checkLeaf(summary, fqdn, anchor) : summary.error ? [{ text: summary.error, tone: 'ko' }] : [summary.ca ? { text: `CA${summary.pathLen !== null ? ` · pathlen ${summary.pathLen}` : ''}`, tone: 'ok' } : { text: 'not a CA', tone: 'ko' }, summary.keyUsage.includes('keyCertSign') ? { text: 'KU keyCertSign', tone: 'ok' } : { text: 'KU without keyCertSign', tone: 'ko' }];
  return (
    <div className="rounded-lg border border-[#252a3a] bg-[#0f1320] px-3 py-2 space-y-2">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider bg-[#161a26] text-[#c8ccd8] border-[#2a3040]">{index === 0 ? 'LEAF' : `CA ${index}`}</span>
        <span className="font-mono text-[#e4e6ed] break-all">{summary.subject || '(no subject)'}</span>
        <span className="text-[#6b7290]">issued by</span>
        <span className="font-mono text-[#c8ccd8] break-all">{summary.issuer || '—'}</span>
        <button onClick={() => setTree(t => !t)} className="ml-auto text-[11px] px-2 py-0.5 rounded-md border bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4]">{tree ? 'Hide tree' : 'Tree'}</button>
      </div>
      <div className="flex flex-wrap gap-1.5">{checks.map(c => <Tone key={c.text} text={c.text} tone={c.tone} title={c.title} />)}</div>
      <div className="flex flex-wrap gap-2">
        <Chip label="SAN" value={[...summary.dnsNames, ...summary.registeredIds.map(o => `RID ${o}`), ...summary.ipAddresses.map(i => `IP ${i}`)].join(', ') || '—'} />
        <Chip label="Valid" value={summary.notBefore && summary.notAfter ? `${summary.notBefore.toISOString().slice(0, 10)} → ${summary.notAfter.toISOString().slice(0, 10)}` : '—'} />
        <Chip label="Key" value={summary.publicKey || '—'} />
        <Chip label="Sig" value={summary.signatureAlgorithm || '—'} />
        <Chip label="Serial" value={summary.serialHex || '—'} />
        {summary.subjectKeyIdHex && <Chip label="SKI" value={summary.subjectKeyIdHex.slice(0, 16) + '…'} title={summary.subjectKeyIdHex} />}
        {summary.authorityKeyIdHex && <Chip label="AKI" value={summary.authorityKeyIdHex.slice(0, 16) + '…'} title={summary.authorityKeyIdHex} />}
        {summary.sha256Hex && <Chip label="SHA-256" value={summary.sha256Hex.slice(0, 16) + '…'} title={summary.sha256Hex} copy />}
        <Chip label="DER" value={byteCountText(summary.derBytes)} />
      </div>
      {tree && decoded && <IpadPayloadView title={`Certificate ${index + 1}`} hex={hex} result={decoded} rootType="Certificate" note="PKIX" foldDepth={3} />}
    </div>
  );
}

/** Two chains side by side: the one nginx serves (the MITM chain) and the one the real eIM presented to mitmproxy. */
function Chains({ served, servedFile, eim, fqdn, ciRoot }: { served: string[]; servedFile: string | null; eim: string[]; fqdn: string; ciRoot: X509Summary | null }) {
  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
      <Section title="Served by nginx — the MITM chain" note={servedFile ?? 'the bridge did not report the served file'}>
        {served.length === 0 ? <p className="text-[11px] text-[#4a5068]">No certificate — the PKI is not built, or the page is offline.</p> : served.map((b64, i) => <CertificateCard key={i} b64={b64} index={i} fqdn={fqdn} anchor={i + 1 < served.length ? null : ciRoot} isLeaf={i === 0} />)}
      </Section>
      <Section title="Presented by the real eIM — leg B" note="as mitmproxy received it (certificate_list)">
        {eim.length === 0 ? <p className="text-[11px] text-[#4a5068]">No chain yet — the eIM chain is on the response record (connection_strategy = lazy).</p> : eim.map((b64, i) => <CertificateCard key={i} b64={b64} index={i} fqdn={fqdn} anchor={null} isLeaf={i === 0} />)}
      </Section>
    </div>
  );
}

function Headers({ record, direction, title }: { record: FlowRecord | null; direction: 'sent' | 'received'; title: string }) {
  if (!record) return null;
  const line = direction === 'sent' ? `${record.method ?? ''} ${record.path ?? ''} ${record.httpVersion ?? ''}`.trim() : `${record.httpVersion ?? 'HTTP/1.1'} ${record.status ?? ''} ${record.reason ?? ''}`.trim();
  return (
    <div className="rounded-lg border border-[#252a3a] bg-[#0f1320] overflow-hidden">
      <div className="px-3 py-1.5 flex flex-wrap items-center gap-2 border-b border-[#1e2230] text-[11px]">
        <span className={`inline-flex items-center gap-1 text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider ${DIRECTION_STYLES[direction]}`}>
          {direction === 'sent' ? <ArrowRight className="w-3 h-3" /> : <ArrowLeft className="w-3 h-3" />}
          {direction === 'sent' ? 'client → server' : 'server → client'}
        </span>
        <span className="font-mono text-[#e4e6ed]">{line}</span>
        <span className="text-[#6b7290]">{title}</span>
        <span className="ml-auto text-[#6b7290]">{clockOf(record.tStart ?? record.ts)} · {byteCountText(record.size)}</span>
      </div>
      <div className="px-3 py-1.5 font-mono text-[11px] grid grid-cols-[minmax(120px,max-content)_minmax(0,1fr)] gap-x-3 gap-y-0.5">
        {record.headers.length === 0 && <span className="text-[#4a5068] col-span-2">(no header)</span>}
        {record.headers.map(([k, v], i) => (
          <div key={`${k}-${i}`} className="contents">
            <span className="text-[#8b92a8] break-all">{k}</span>
            <span className="text-[#c8ccd8] break-all">{v}</span>
          </div>
        ))}
        {record.front && Object.entries(record.front).some(([, v]) => v) && (
          <>
            <span className="text-[#4a5068] col-span-2 pt-1">lifted by the addon before the eIM (leg A headers nginx added)</span>
            {Object.entries(record.front).filter(([, v]) => v).map(([k, v]) => (
              <div key={k} className="contents">
                <span className="text-[#4a5068] break-all">{k}</span>
                <span className="text-[#6b7290] break-all">{v}</span>
              </div>
            ))}
          </>
        )}
      </div>
    </div>
  );
}

function ConnectionCard({ c, fqdn, served, servedFile, ciRoot, keepaliveS, now }: { c: TcpConnection; fqdn: string; served: string[]; servedFile: string | null; ciRoot: X509Summary | null; keepaliveS: number; now: number | null }) {
  const a = c.legA;
  const b = c.legB;
  const idle = idleText(c, keepaliveS, now);
  return (
    <div className="px-3 pb-3 pt-1 bg-[#0b0e17]/60 space-y-3">
      {c.tlsFailure && (
        <div className="rounded-lg border border-[#452023] bg-[#2a0f12] px-3 py-2 text-xs text-[#f87171] space-y-1">
          <p className="font-semibold">The handshake failed — {explainHandshakeFailure(c.tlsFailure.text)}</p>
          <p className="font-mono text-[11px] text-[#fca5a5] break-all">{clock(c.tlsFailure.time)} [{c.tlsFailure.level}] {c.tlsFailure.text}{c.tlsFailure.client ? ` · client ${c.tlsFailure.client}` : ''}{c.tlsFailure.server ? ` · server ${c.tlsFailure.server}` : ''}</p>
          <p className="text-[#fca5a5]/80">The nginx error line carries no client port: in the APDU plane (M3) the matching CLOSE CHANNEL is the one within 2 s of this time.</p>
        </div>
      )}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <Section title="Leg A — eUICC → nginx" note={a.from ? `from the ${a.from}` : 'no TLS facts (no request reached nginx)'}>
          <div className="flex flex-wrap gap-2">
            <Chip label="Client" value={c.client || '—'} title="The emulator's socket local port identifies the BIP channel" />
            {c.conn !== null && <Chip label="$connection" value={String(c.conn)} />}
            <Chip label="Protocol" value={a.proto || '—'} accent={a.proto === 'TLSv1.2' ? 'text-[#4ade80]' : a.proto ? 'text-[#fbbf24]' : undefined} />
            <Chip label="Cipher" value={a.cipher || '—'} />
            <Chip label="Curve" value={a.curve || '—'} />
            <Chip label="Sigalg" value={a.sigalg || '—'} />
            <Chip label="SNI" value={a.sni || (a.from ? '(none)' : '—')} accent={a.sni && a.sni.toLowerCase() === fqdn.toLowerCase() ? 'text-[#4ade80]' : a.sni ? 'text-[#fbbf24]' : undefined} title={a.sni && a.sni.toLowerCase() !== fqdn.toLowerCase() ? `≠ ${fqdn} — the default server still serves the one certificate` : undefined} />
            <Chip label="Session" value={a.reused === null ? '—' : a.reused ? 'reused' : 'new'} title="$ssl_session_reused — always new with ssl_session_cache off" />
            <Chip label="Offered suites" value={a.offeredCiphers.length ? a.offeredCiphers.join(' ') : '—'} title="$ssl_ciphers — what the eUICC's ClientHello proposed" />
            <Chip label="Offered curves" value={a.offeredCurves.length ? a.offeredCurves.join(' ') : '—'} title="$ssl_curves" />
            <Chip label="Requests" value={`${c.exchanges.length}${c.access.length ? ` · ${byteCountText(c.bytesIn)} in · ${byteCountText(c.bytesOut)} out` : ''}`} />
            {idle && <Chip label="Keep-alive" value={idle} accent={c.closedByNginx ? 'text-[#fbbf24]' : undefined} title="PLAN §4.1: an idle connection nginx closes appears to the IPAe as a FIN — Channel status 05 and a new handshake for the next message" />}
          </div>
        </Section>
        <Section title="Leg B — mitmproxy → eIM" note={b ? 'from the addon (server_conn)' : 'no server connection yet'}>
          <div className="flex flex-wrap gap-2">
            <Chip label="Peer" value={b?.peer || '—'} />
            <Chip label="SNI sent" value={b?.sni || '—'} />
            <Chip label="Protocol" value={b?.tls || '—'} />
            <Chip label="Cipher" value={b?.cipher || '—'} />
            <Chip label="ALPN" value={b?.alpn || '(none)'} />
            {b?.tlsSetup && <Chip label="TLS up at" value={clockOf(b.tlsSetup)} />}
            <Chip label="Chain" value={b ? `${b.certChainB64.length} certificate(s)` : '—'} />
          </div>
        </Section>
      </div>
      {!c.tlsFailure && <Chains served={served} servedFile={servedFile} eim={b?.certChainB64 ?? []} fqdn={fqdn} ciRoot={ciRoot} />}
      {c.exchanges.length > 0 && (
        <Section title="HTTP messages" note={`${c.exchanges.length} exchange(s) on this connection`}>
          {c.exchanges.map(x => {
            const r = exchangeResult(x, now ?? Date.now());
            const rt = roundTripMs(x);
            return (
              <div key={x.flowId} className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2 text-[11px]">
                  <Tone text={r.text} tone={r.tone} title={r.title} />
                  <span className="font-mono text-[#8b92a8]">{x.flowId.slice(0, 8)}</span>
                  {rt !== undefined && <span className="text-[#6b7290]">{rt} ms</span>}
                  {x.error && <span className="text-[#f87171] break-all">{x.error.error}</span>}
                </div>
                <Headers record={x.request} direction="sent" title="request" />
                <Headers record={x.response} direction="received" title="response" />
              </div>
            );
          })}
        </Section>
      )}
      {c.exchanges.length === 0 && c.access.length > 0 && (
        <Section title="Access log only" note="nginx answered without the addon seeing a record">
          {c.access.map(l => <p key={l.rid} className="font-mono text-[11px] text-[#c8ccd8]">{clock(l.time)} {l.req} → {l.status} · {byteCountText(l.respBytes)} · {l.rt} s</p>)}
        </Section>
      )}
    </div>
  );
}

const GRID = 'grid grid-cols-[22px_100px_minmax(0,1fr)_150px_60px_150px]';

export interface TlsHttpListProps {
  connections: TcpConnection[];
  fqdn: string;
  servedChainB64: string[];
  servedChainFile: string | null;
  ciRootB64: string[];
  keepaliveS: number;
  /** null for a loaded session (no idle computation). */
  now: number | null;
}

export function TlsHttpList({ connections, fqdn, servedChainB64, servedChainFile, ciRootB64, keepaliveS, now }: TlsHttpListProps) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [ciRoot, setCiRoot] = useState<X509Summary | null>(null);
  useEffect(() => {
    if (!ciRootB64[0]) { setCiRoot(null); return; }
    let live = true;
    void summarizeCertificateWithHash(base64ToBytes(ciRootB64[0])).then(s => { if (live) setCiRoot(s); });
    return () => { live = false; };
  }, [ciRootB64]);
  const toggle = (key: string) => setExpanded(prev => { const n = new Set(prev); if (!n.delete(key)) n.add(key); return n; });
  const failures = connections.filter(c => c.tlsFailure).length;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <Lock className="w-4 h-4 text-[#3b82f6]" />
        <span className="text-sm font-bold text-[#e4e6ed]">TLS & HTTP</span>
        <span className="text-xs text-[#4a5068] bg-[#161a26] px-2 py-0.5 rounded-full border border-[#252a3a]">{connections.length} connection(s)</span>
        {failures > 0 && <Tone text={`${failures} failed handshake(s)`} tone="ko" />}
        <span className="text-xs text-[#6b7290]">one card per TCP connection to nginx — leg A from the access log, leg B from the addon, both chains, the headers of every message</span>
      </div>
      {connections.length === 0 ? (
        <p className="text-xs text-[#4a5068] pl-6">No TCP connection yet — the first handshake with nginx appears here with its suite, curve and SNI, and its chain.</p>
      ) : (
        <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
          <div className="overflow-x-auto">
            <div className="min-w-[760px]">
              <div className={`${GRID} bg-[#161a26] text-[#6b7290] text-xs`}>
                <div />
                <div className="px-2 py-2 font-semibold uppercase tracking-wider">Time</div>
                <div className="px-2 py-2 font-semibold uppercase tracking-wider">Connection</div>
                <div className="px-2 py-2 font-semibold uppercase tracking-wider">Leg A</div>
                <div className="px-2 py-2 font-semibold uppercase tracking-wider">Msgs</div>
                <div className="px-2 py-2 font-semibold uppercase tracking-wider">State</div>
              </div>
              {connections.map(c => {
                const open = expanded.has(c.key);
                const last = c.exchanges[c.exchanges.length - 1];
                const lastResult = last ? exchangeResult(last, now ?? Date.now()) : null;
                const state: { text: string; tone: ResultTone; title?: string } = c.tlsFailure
                  ? { text: 'TLS', tone: 'ko', title: explainHandshakeFailure(c.tlsFailure.text) }
                  : c.closedByNginx ? { text: `closed after ${keepaliveS} s idle`, tone: 'warn' }
                  : lastResult ? lastResult : { text: 'open', tone: 'neutral' };
                return (
                  <div key={c.key} data-conn-key={c.key} className="border-t border-[#171b27]">
                    <div onClick={() => toggle(c.key)} className={`${GRID} items-center text-xs cursor-pointer transition-colors ${open ? 'bg-[#141926]' : 'hover:bg-[#12151f]'}`}>
                      <div className="pl-1.5 py-1.5"><ChevronRight className={`w-3.5 h-3.5 text-[#6b7290] transition-transform ${open ? 'rotate-90' : ''}`} /></div>
                      <div className="px-2 py-1.5 font-mono text-[11px] text-[#94a3b8]">{clock(c.firstAt)}</div>
                      <div className="px-2 py-1.5 min-w-0 text-[11px] truncate whitespace-nowrap">
                        {c.tlsFailure ? <ShieldAlert className="inline w-3.5 h-3.5 text-[#f87171] mr-1.5 -mt-0.5" /> : <ShieldCheck className="inline w-3.5 h-3.5 text-[#4ade80] mr-1.5 -mt-0.5" />}
                        <span className="font-mono text-[#5eead4]">{c.client || '(client unknown)'}</span>
                        <span className="text-[#4a5068]"> → nginx</span>
                        {c.conn !== null && <span className="text-[#6b7290]"> · conn {c.conn}</span>}
                        {c.legB?.peer && <span className="text-[#4a5068]"> · mitmproxy → {c.legB.peer}{c.legB.sni ? ` (SNI ${c.legB.sni})` : ''}</span>}
                      </div>
                      <div className="px-2 py-1.5 font-mono text-[11px] text-[#c8ccd8] truncate" title={[c.legA.proto, c.legA.cipher, c.legA.curve].filter(Boolean).join(' · ')}>{c.legA.proto ? `${c.legA.proto} · ${c.legA.curve}` : '—'}</div>
                      <div className="px-2 py-1.5 font-mono text-[11px] text-[#c8ccd8]">{c.exchanges.length || (c.access.length ? `${c.access.length}*` : '0')}</div>
                      <div className="px-2 py-1.5 min-w-0"><Tone text={state.text} tone={state.tone} title={state.title} /></div>
                    </div>
                    {open && <ConnectionCard c={c} fqdn={fqdn} served={servedChainB64} servedFile={servedChainFile} ciRoot={ciRoot} keepaliveS={keepaliveS} now={now} />}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
