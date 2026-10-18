/**
 * The Network tab (PLAN.md §4.4, §4.7): the network.ini profile as fact
 * chips, the emulator state line, the TERMINAL PROFILE chips (Authored |
 * Reference), the channel table, the timers, the STATUS counter, the amber
 * idle lines with their buttons, the `not faithful` policies, the `cat` event
 * list, and *Apply and reset the card* / *Release the eUICC*.
 */
import { useMemo, useState } from 'react';
import { CreditCard, RotateCcw, Unplug, Radio, Timer, Zap, MapPin, RefreshCw, Trash2 } from 'lucide-react';
import { CopyButton } from './CopyButton';
import { decodeTerminalProfile, profileHighlights } from '../utils/terminalInfo';
import { describeCatState, EMULATOR_STATE_TEXT, type CatBridge, type CatEvent, type CatSnapshot } from '../live/useCatBridge';
import type { ResultTone } from '../utils/flowModel';

const TONE_STYLES: Record<ResultTone, string> = {
  ok: 'bg-[#0d2818] text-[#4ade80] border-[#1a4028]',
  ko: 'bg-[#2a0f12] text-[#f87171] border-[#452023]',
  warn: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]',
  neutral: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};
const KIND_STYLES: Record<string, string> = {
  state: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]', proactive: 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]', envelope: 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]',
  channel: 'bg-[#1a2a10] text-[#a3e635] border-[#2f4a1a]', data: 'bg-[#1a2a10] text-[#a3e635] border-[#2f4a1a]', timer: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]',
  error: 'bg-[#2a0f12] text-[#f87171] border-[#452023]', warn: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]', rewritten: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]',
  idle: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]', 'idle-offer': 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]', refresh: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]',
};
const clock = (ms: number) => { const d = new Date(ms); const p = (n: number, w = 2) => String(n).padStart(w, '0'); return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`; };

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
function Card({ icon: Icon, title, right, children }: { icon: typeof Radio; title: string; right?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] px-4 py-3 space-y-2">
      <div className="flex items-center gap-2">
        <Icon className="w-4 h-4 text-[#3b82f6]" />
        <span className="text-sm font-semibold text-[#e4e6ed]">{title}</span>
        {right && <span className="ml-auto flex items-center gap-1.5">{right}</span>}
      </div>
      {children}
    </div>
  );
}
const SMALL = 'flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors bg-[#161a26] border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4] disabled:opacity-40 disabled:cursor-not-allowed';

function Segmented<T extends string>({ value, options, onChange, disabled }: { value: T; options: { id: T; label: string; title?: string }[]; onChange: (v: T) => void; disabled?: boolean }) {
  return (
    <div className="inline-flex rounded-lg border border-[#252a3a] overflow-hidden">
      {options.map(o => (
        <button key={o.id} onClick={() => onChange(o.id)} disabled={disabled} title={o.title} className={`text-[11px] px-3 py-1.5 transition-colors disabled:opacity-40 ${value === o.id ? 'bg-[#3b82f6]/10 text-[#93c5fd]' : 'bg-[#161a26] text-[#4a5068] hover:text-[#8b92a8]'}`}>{o.label}</button>
      ))}
    </div>
  );
}

/** A setting of network.ini as a select, written through POST /network. */
function Setting({ label, section, keyName, value, options, cat, title, flag }: { label: string; section: string; keyName: string; value: string; options: string[]; cat: CatBridge; title?: string; flag?: boolean }) {
  return (
    <label className="flex items-center gap-1.5 px-2.5 py-1 bg-[#161a26] rounded-lg border border-[#252a3a] text-xs" title={title}>
      <span className="text-[#6b7290]">{label}</span>
      <select value={value} onChange={e => void cat.setNetwork([{ section, key: keyName, value: e.target.value }])} className="bg-transparent font-mono text-[#c8ccd8] focus:outline-hidden">
        {options.map(o => <option key={o} value={o} className="bg-[#161a26]">{o}</option>)}
      </select>
      {flag && <Tone text="not faithful" tone="warn" title="A real device would not do this — the rows it changes are flagged rewritten" />}
    </label>
  );
}

function profileChips(hex: string): { label: string; value: string }[] {
  try { return profileHighlights(decodeTerminalProfile(hex)); } catch { return []; }
}

export function NetworkTab({ cat, sessionLabel, events: offlineEvents, onClear }: { cat: CatBridge; sessionLabel: string; events?: CatEvent[]; onClear: () => void }) {
  const s: CatSnapshot | null = cat.snapshot;
  const e = s?.emulator ?? null;
  const events = sessionLabel && offlineEvents ? offlineEvents : cat.events;
  const [kinds, setKinds] = useState<Set<string>>(new Set());
  const status = describeCatState(cat);
  const connected = !sessionLabel && !!s?.session;
  const running = !!e && ['profile-sent', 'cat-ready', 'registered'].includes(e.state);
  const profile = useMemo(() => (e ? profileChips(e.profile.hex) : []), [e]);
  const seen = useMemo(() => [...new Set(events.map(ev => ev.kind))], [events]);
  const visible = useMemo(() => (kinds.size ? events.filter(ev => kinds.has(ev.kind)) : events), [events, kinds]);
  const idle = useMemo(() => [...events].reverse().find(ev => ev.kind === 'idle' || ev.kind === 'idle-offer'), [events]);
  const settings = s?.settings;

  if (!connected && !sessionLabel) {
    return (
      <div className="flex-1 flex items-center justify-center py-16 bg-[#0b0e17]">
        <div className="text-center max-w-md px-6">
          <CreditCard className="w-16 h-16 mx-auto mb-4 text-[#252a3a]" strokeWidth={1.5} />
          <p className="text-[#5a6078] text-lg font-medium">No eUICC connected</p>
          <p className="text-[#3a4058] text-sm mt-2">Connect the eUICC… from the panel — the terminal profile is sent by itself</p>
          {cat.connectError && <p className="text-xs text-[#f87171] mt-4">{cat.connectError}</p>}
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
      <div className="flex-1 overflow-auto p-4 space-y-3">
        {connected && e && (
          <>
            {/* the emulator state line */}
            <div className="flex flex-wrap items-center gap-2">
              <span className={`inline-block w-2 h-2 rounded-full ${status.tone === 'ok' ? 'bg-[#4ade80]' : status.tone === 'wait' ? 'bg-[#fbbf24] animate-pulse' : 'bg-[#f87171]'}`} />
              <span className="text-sm font-semibold text-[#e4e6ed]">{e.registered ? `Registered on ${e.plmn}` : EMULATOR_STATE_TEXT[e.state]}</span>
              {e.channels.map(ch => <Tone key={ch.id} text={`channel ${ch.id} ${ch.protocol.toUpperCase()}${ch.host ? ` ${ch.host}:${ch.port}` : ' bearer'}`} tone={ch.rewritten ? 'warn' : 'ok'} />)}
              {e.notFaithful && <Tone text="not faithful" tone="warn" title="A policy, the reference profile or force polling is on" />}
              {e.pollingOff && <Tone text="polling off" tone="neutral" />}
              <span className="text-xs text-[#6b7290]">{e.statusTicks} STATUS · {e.proactiveCount} proactive command(s) · poll {e.pollIntervalS} s · {e.counters.envelopes} envelope(s){e.counters.retries93 ? ` · ${e.counters.retries93} × 93 00` : ''}</span>
              <span className="ml-auto flex items-center gap-1.5">
                <button onClick={() => void cat.action('poll-now')} disabled={!running || cat.busy} className={SMALL} title="One STATUS now"><RefreshCw className="w-3.5 h-3.5" />Poll now</button>
                <button onClick={() => void cat.reset(true)} disabled={!s?.session || cat.busy} className={SMALL} title="Cold reset, then TERMINAL PROFILE again with the profile in force"><RotateCcw className="w-3.5 h-3.5" />Apply and reset the card</button>
                <button onClick={() => void cat.release()} disabled={cat.busy} className={`${SMALL} hover:text-[#f87171]`} title="Stop the loop, close every channel, release the reader"><Unplug className="w-3.5 h-3.5" />Release the eUICC</button>
              </span>
            </div>
            {(e.state === 'failed' || e.state === 'lost') && e.lastError && <p className="text-xs text-[#f87171]">{e.lastError}</p>}
            {idle && running && e.statusSinceProactive >= 3 && (
              <div className="rounded-xl border border-[#40300a] bg-[#281d0d] px-4 py-3 space-y-2">
                <p className="text-xs text-[#fbbf24]">{idle.text}</p>
                {e.statusSinceProactive >= 10 && (
                  <div className="flex flex-wrap gap-1.5">
                    <button onClick={() => void cat.action('location-status')} className={SMALL}><MapPin className="w-3.5 h-3.5" />Send Location status again</button>
                    <button onClick={() => void cat.action('fire-timers')} disabled={e.timers.length === 0} className={SMALL} title={e.timers.length ? `${e.timers.length} timer(s) running` : 'no timer running'}><Timer className="w-3.5 h-3.5" />Fire the timers</button>
                    <button onClick={() => void cat.action('reference-profile')} disabled={e.profile.active === 'reference'} className={SMALL} title="network.ini [terminal] profile_active = reference, then a cold reset"><CreditCard className="w-3.5 h-3.5" />Use the reference profile</button>
                    <button onClick={() => void cat.action('force-polling')} disabled={!e.policies.forcePolling} className={SMALL} title={e.policies.forcePolling ? 'The proprietary 81 00 00 00 03 40 01 01 of the LE910 trace (not faithful)' : 'Allowed with [terminal] force_polling = on only'}><Zap className="w-3.5 h-3.5" />Force polling</button>
                  </div>
                )}
              </div>
            )}

            <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
              <Card icon={CreditCard} title="TERMINAL PROFILE" right={
                <Segmented value={e.profile.active} options={[{ id: 'authored', label: 'Authored', title: 'The 33 bytes of PLAN §4.7' }, { id: 'reference', label: 'Reference (SIMple)', title: 'SIMple\'s known-good handset profile, for A/B tests' }]} onChange={v => void cat.setNetwork([{ section: 'terminal', key: 'profile_active', value: v }])} disabled={cat.busy} />
              }>
                <p className="text-[11px] text-[#6b7290]">{e.profile.bytes} bytes · answered {e.profile.sw ? e.profile.sw.replace(/(..)(..)/, '$1 $2') : '—'} · applied by <em>Apply and reset the card</em>{settings && settings.profileActive !== e.profile.active ? <span className="text-[#fbbf24]"> · network.ini now says {settings.profileActive}: reset to apply</span> : null}</p>
                <div className="flex items-center gap-2 text-[11px] font-mono text-[#c8ccd8] break-all group"><span>{e.profile.hex.replace(/(..)/g, '$1 ').trim()}</span><CopyButton text={e.profile.hex} /></div>
                <div className="flex flex-wrap gap-1.5">{profile.map(h => <Chip key={h.label} label={h.label} value={h.value} />)}</div>
              </Card>
              <Card icon={MapPin} title="Network (network.ini)" right={<span className="text-[11px] text-[#6b7290] font-mono truncate" title={s?.networkIni}>{s?.networkIni.split('/').pop()}</span>}>
                {settings && (
                  <div className="flex flex-wrap gap-1.5">
                    <Chip label="PLMN" value={`${settings.plmn.mcc}-${settings.plmn.mnc}`} />
                    <Chip label="TAC" value={settings.plmn.tac} />
                    <Chip label="Cell" value={settings.plmn.cellId} />
                    <Chip label="Access" value={settings.plmn.accessTechnology === 8 ? 'E-UTRAN (08)' : settings.plmn.accessTechnology === 3 ? 'UTRAN (03)' : settings.plmn.accessTechnology === 0 ? 'GERAN (00)' : String(settings.plmn.accessTechnology)} />
                    <Setting label="Location status" section="plmn" keyName="location_status" value={settings.locationStatus === 1 ? 'limited' : settings.locationStatus === 2 ? 'no-service' : 'normal'} options={['normal', 'limited', 'no-service']} cat={cat} title="Written to network.ini and re-sent as a Location status envelope" />
                    <Chip label="IMEI" value={settings.imei} />
                    <Chip label="DNS handed out" value={settings.dns.join(', ')} accent="text-[#5eead4]" title="One 40 05 21 object per address in the qualifier-09 terminal response; must equal lab.ini bind_ip" />
                    <Chip label="Local address" value={settings.localIp} />
                    <Chip label="Proxy address" value={settings.proxyIp} />
                    <Chip label="Buffer" value={`${settings.bufferSize} B`} />
                    <Chip label="Channels" value={String(settings.channels)} />
                    <Chip label="Poll interval" value={`${e.pollIntervalS} s`} />
                    <Chip label="Events" value={e.eventList.join(', ') || '—'} />
                  </div>
                )}
                {settings && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    <Setting label="destination" section="policy" keyName="destination" value={settings.policies.destination === 'map' ? 'map' : settings.policies.destination} options={['follow', 'force-nginx', ...(settings.policies.destination === 'map' ? ['map'] : [])]} cat={cat} flag={settings.policies.destination !== 'follow'} title="follow: TCP goes where the card says · force-nginx: every TCP channel to proxy_ip:443" />
                    <Setting label="dns" section="policy" keyName="dns" value={settings.policies.dns} options={['resolver', 'redirect', 'answer-in-emulator', 'none']} cat={cat} flag={settings.policies.dns !== 'resolver'} title="resolver: UDP/53 goes where the card says · redirect: to the lab responder · answer-in-emulator: A for the eIM FQDN in-process" />
                    <Setting label="force_polling" section="terminal" keyName="force_polling" value={settings.policies.forcePolling ? 'on' : 'off'} options={['off', 'on']} cat={cat} flag={settings.policies.forcePolling} title="Allows the proprietary polling kick of the LE910 trace" />
                  </div>
                )}
              </Card>
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
              <Card icon={Radio} title="Channels" right={<span className="text-[11px] text-[#6b7290]">{e.channels.length} open · {e.counters.dataAvailable} Data available</span>}>
                {e.channels.length === 0 ? <p className="text-xs text-[#4a5068]">No channel open — the next OPEN CHANNEL appears here with its socket.</p> : (
                  <div className="rounded-lg border border-[#252a3a] overflow-hidden text-[11px]">
                    <div className="grid grid-cols-[40px_60px_minmax(0,1.4fr)_minmax(0,1fr)_80px_110px_90px] bg-[#161a26] text-[#6b7290] font-semibold uppercase tracking-wider">
                      {['Id', 'Proto', 'Destination', 'Card asked', 'Local', 'Bytes ↑ / ↓', 'State'].map(h => <div key={h} className="px-2 py-1">{h}</div>)}
                    </div>
                    {e.channels.map(ch => (
                      <div key={ch.id} className="grid grid-cols-[40px_60px_minmax(0,1.4fr)_minmax(0,1fr)_80px_110px_90px] border-t border-[#171b27] font-mono text-[#c8ccd8]">
                        <div className="px-2 py-1">{ch.id}</div>
                        <div className="px-2 py-1">{ch.protocol.toUpperCase()}</div>
                        <div className="px-2 py-1 truncate">{ch.host ? `${ch.host}:${ch.port}` : 'bearer only'}{ch.rewritten && <span className="ml-1.5 text-[#fbbf24]">rewritten</span>}</div>
                        <div className="px-2 py-1 truncate text-[#6b7290]">{ch.cardHost ? `${ch.cardHost}:${ch.cardPort}` : '—'}</div>
                        <div className="px-2 py-1">{ch.localPort ?? '—'}</div>
                        <div className="px-2 py-1">{ch.bytesOut} / {ch.bytesIn}{ch.waiting ? <span className="text-[#fbbf24]"> (+{ch.waiting})</span> : null}</div>
                        <div className="px-2 py-1"><Tone text={ch.dropped ? 'link dropped' : ch.established ? 'established' : 'opening'} tone={ch.dropped ? 'warn' : ch.established ? 'ok' : 'neutral'} /></div>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
              <Card icon={Timer} title="Timers" right={<span className="text-[11px] text-[#6b7290]">{e.timers.length} running · {e.envelopesQueued} envelope(s) queued</span>}>
                {e.timers.length === 0 ? <p className="text-xs text-[#4a5068]">No timer running — TIMER MANAGEMENT starts up to eight; expirations go back as D7 envelopes.</p> : (
                  <div className="flex flex-wrap gap-1.5">{e.timers.map(t => <Chip key={t.id} label={`timer ${t.id}`} value={`${t.remainingS} s left of ${t.seconds}`} />)}</div>
                )}
              </Card>
            </div>
          </>
        )}

        <Card icon={Radio} title="Emulator events" right={
          <>
            <span className="text-xs text-[#4a5068] bg-[#161a26] px-2 py-0.5 rounded-full border border-[#252a3a]">{visible.length}</span>
            <button onClick={onClear} disabled={events.length === 0 || !!sessionLabel} className={`${SMALL} hover:text-[#f87171]`} title={sessionLabel ? 'Close the loaded session first' : 'Empty the list (cat.jsonl keeps every event)'}><Trash2 className="w-3.5 h-3.5" />Clear</button>
          </>
        }>
          {seen.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {seen.map(k => <button key={k} onClick={() => setKinds(prev => { const n = new Set(prev); if (!n.delete(k)) n.add(k); return n; })} className={`text-[11px] px-2.5 py-1 rounded-lg border transition-colors ${!kinds.size || kinds.has(k) ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]' : 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]'}`}>{k}</button>)}
            </div>
          )}
          {visible.length === 0 ? <p className="text-xs text-[#4a5068]">No event yet — state changes, proactive commands, channels, timers and envelopes appear here.</p> : (
            <div className="font-mono text-[11px] max-h-[420px] overflow-auto rounded-lg border border-[#171b27]">
              {visible.map(ev => (
                <div key={ev.seq} className="flex items-start gap-2 px-3 py-0.5 border-b border-[#171b27] hover:bg-[#0f1320]">
                  <span className="text-[#94a3b8] shrink-0 w-[92px]">{clock(ev.time)}</span>
                  <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider shrink-0 ${KIND_STYLES[ev.kind] ?? 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]'}`}>{ev.kind.toUpperCase()}</span>
                  <span className={`min-w-0 break-words ${ev.kind === 'error' ? 'text-[#f87171]' : ev.kind === 'warn' || ev.kind === 'rewritten' || ev.kind.startsWith('idle') ? 'text-[#fbbf24]' : 'text-[#c8ccd8]'}`}>{ev.text}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
