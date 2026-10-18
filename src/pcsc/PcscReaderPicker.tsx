import { useEffect } from 'react';
import { CreditCard, X, Unplug, Usb, Loader2, CheckCircle2, AlertTriangle, Terminal, ShieldAlert, Globe } from 'lucide-react';
import type { PcscBridgeRefusal, PcscReader, PcscReaderInfo } from './usePcscReader';
import { PAGE_HAS_ORIGIN, PAGE_IS_LOCAL, PAGE_ORIGIN, PCSC_BRIDGE_RETRY_MS, pcscBridgeCommand } from './usePcscReader';
import { spacedHex } from './pcscApdu';
import { CopyButton } from '../components/CopyButton';

function ReaderStatus({ reader }: { reader: PcscReaderInfo }) {
  if (reader.card === 'present' && reader.exclusive) {
    return <span className="text-[11px] px-2 py-0.5 rounded-full border bg-[#281d0d] border-[#40300a] text-[#fbbf24]">Held by another application</span>;
  }
  const pills: Record<PcscReaderInfo['card'], [string, string]> = {
    present: ['SIM card inserted', 'bg-[#0d2818] border-[#1a4028] text-[#4ade80]'],
    empty: ['Empty', 'bg-[#161a26] border-[#252a3a] text-[#8b92a8]'],
    mute: ['Card not answering', 'bg-[#2a0f12] border-[#452023] text-[#f87171]'],
    unavailable: ['Unavailable', 'bg-[#281d0d] border-[#40300a] text-[#fbbf24]'],
    unknown: ['Unknown state', 'bg-[#161a26] border-[#252a3a] text-[#8b92a8]'],
  };
  const [text, style] = pills[reader.card];
  return <span className={`text-[11px] px-2 py-0.5 rounded-full border whitespace-nowrap ${style}`}>{text}</span>;
}

function Command({ text }: { text: string }) {
  return (
    <div className="mt-3 flex items-center gap-2 px-3 py-2 rounded-lg bg-[#0b0e17] border border-[#252a3a] font-mono text-xs text-[#5eead4]">
      <Terminal className="w-3.5 h-3.5 shrink-0 text-[#4a5068]" />
      <span className="min-w-0 flex-1 wrap-break-word">{text}</span>
      <CopyButton text={text} alwaysVisible />
    </div>
  );
}

/** A page served from anywhere else than this computer: the bridge, and the browser, must let it reach the readers. */
function RemotePageNote() {
  if (!PAGE_HAS_ORIGIN) {
    return (
      <p className="text-[11px] text-[#fcd34d] mt-3 leading-relaxed">
        This page was opened from a file, which the bridge cannot let in: serve comXplorer from a web server (<span className="font-mono">npm run dev</span>).
      </p>
    );
  }
  return (
    <div className="mt-3 flex items-start gap-2 text-[11px] text-[#8b92a8] leading-relaxed">
      <Globe className="w-3.5 h-3.5 shrink-0 mt-0.5 text-[#6b7290]" />
      <p>
        This page comes from <span className="font-mono text-[#c0c4d4]">{PAGE_ORIGIN}</span>, not from this computer, so the bridge only lets it in once
        allowed — that is what <span className="font-mono">--allow</span> does. If the bridge is already running, the browser may be keeping this page off
        your computer: allow its <span className="text-[#c0c4d4]">local network access</span> (the icon left of the address → Site settings), then wait a
        moment.
      </p>
    </div>
  );
}

function BridgeHelp({ url }: { url: string }) {
  return (
    <div className="p-4 rounded-xl border border-[#452023] bg-[#2a0f12]/60 text-sm">
      <div className="flex items-center gap-2 text-[#f87171] font-medium">
        <Unplug className="w-4 h-4" />
        {PAGE_IS_LOCAL ? 'The PC/SC bridge is not running' : 'Cannot reach the PC/SC bridge'}
      </div>
      <p className="text-xs text-[#fca5a5]/80 mt-2 leading-relaxed">
        A browser cannot reach smart card readers by itself. Start the small local bridge on this computer — the readers appear here as soon as it answers on{' '}
        <span className="font-mono">{url}</span>.
      </p>
      <Command text={pcscBridgeCommand()} />
      <p className="text-[11px] text-[#8b92a8] mt-2">
        On Windows you can also double-click <span className="font-mono">local-bridge\start-pcsc-bridge.bat</span>
        {PAGE_IS_LOCAL || !PAGE_HAS_ORIGIN ? '.' : ' and answer y when it asks about this page.'}
      </p>
      {!PAGE_IS_LOCAL && <RemotePageNote />}
    </div>
  );
}

/** The bridge answers, but does not let this page in. */
function BridgeRefused({ refusal }: { refusal: PcscBridgeRefusal | null }) {
  const origin = refusal?.origin ?? PAGE_ORIGIN;
  const prompt = refusal?.prompt ?? 'unavailable';
  return (
    <div className="p-4 rounded-xl border border-[#40300a] bg-[#281d0d]/60 text-sm">
      <div className="flex items-center gap-2 text-[#fbbf24] font-medium">
        <ShieldAlert className="w-4 h-4" />
        The PC/SC bridge refuses this page
      </div>
      <p className="text-xs text-[#fcd34d]/80 mt-2 leading-relaxed">
        The bridge is running, but only pages served from this computer may use your card readers until you allow others — so that no other web site can
        send APDUs to your card. This page comes from <span className="font-mono text-[#fde68a] wrap-break-word">{origin}</span>.
      </p>
      {prompt === 'no-origin' ? (
        <p className="text-xs text-[#fde68a] mt-3 leading-relaxed">
          This page was opened from a file, which the bridge cannot let in: serve comXplorer from a web server (<span className="font-mono">npm run dev</span>).
        </p>
      ) : prompt === 'asking' ? (
        <p className="mt-3 px-3 py-2 rounded-lg bg-[#0b0e17] border border-[#40300a] text-xs text-[#fde68a] leading-relaxed">
          The bridge window asks whether to allow this page: type <span className="font-mono font-semibold">y</span> and press{' '}
          <span className="font-mono font-semibold">Enter</span> there. The readers appear here right after, and the bridge remembers the answer.
        </p>
      ) : (
        <>
          <p className="text-xs text-[#fcd34d]/80 mt-3 leading-relaxed">
            {prompt === 'declined'
              ? 'It was answered no in the bridge window. Restart the bridge to be asked again, or start it with:'
              : refusal?.detailed
                ? 'Restart the bridge with:'
                : 'This bridge does not say why: update it (git pull), then restart it with:'}
          </p>
          <Command text={pcscBridgeCommand(origin)} />
          {!refusal?.detailed && (
            <p className="text-[11px] text-[#8b92a8] mt-2 leading-relaxed">
              An older bridge lets the page in when started with the environment variable{' '}
              <span className="font-mono wrap-break-word">PCSC_BRIDGE_ORIGINS={origin}</span>.
            </p>
          )}
        </>
      )}
    </div>
  );
}

export function PcscReaderPicker({ pcsc, onSelect }: { pcsc: PcscReader; onSelect: (reader: string) => void }) {
  const { closePicker } = pcsc;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') closePicker();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [closePicker]);

  const { bridge, bridgeStatus, readers } = pcsc;
  const helperStarting = bridgeStatus === 'online' && (bridge?.helper === 'starting' || bridge?.helper === 'stopped');
  const helperFailed = bridgeStatus === 'online' && bridge?.helper === 'failed';
  const ready = bridgeStatus === 'online' && bridge?.helper === 'ready';

  const bridgeDown = bridgeStatus === 'unreachable' || bridgeStatus === 'refused';

  let body: React.ReactNode;
  if (bridgeStatus === 'unreachable') {
    body = <BridgeHelp url={pcsc.bridgeUrl} />;
  } else if (bridgeStatus === 'refused') {
    body = <BridgeRefused refusal={pcsc.refusal} />;
  } else if (bridgeStatus === 'connecting' || helperStarting) {
    body = (
      <div className="flex items-center justify-center gap-2 py-10 text-sm text-[#8b92a8]">
        <Loader2 className="w-4 h-4 animate-spin" />
        {bridgeStatus === 'connecting' ? 'Contacting the PC/SC bridge…' : 'Starting the PC/SC helper…'}
      </div>
    );
  } else if (helperFailed) {
    body = (
      <div className="p-4 rounded-xl border border-[#452023] bg-[#2a0f12]/60">
        <div className="flex items-center gap-2 text-sm text-[#f87171] font-medium">
          <AlertTriangle className="w-4 h-4" />
          The bridge could not start its PC/SC helper
        </div>
        <pre className="mt-2 max-h-48 overflow-auto text-[11px] font-mono text-[#fca5a5]/80 whitespace-pre-wrap wrap-break-word">{bridge?.helperError}</pre>
        <p className="text-[11px] text-[#8b92a8] mt-2">The bridge window shows the same message. It tries again by itself.</p>
      </div>
    );
  } else if (ready && bridge?.serviceError) {
    body = (
      <div className="p-4 rounded-xl border border-[#40300a] bg-[#281d0d]/60 text-xs text-[#fcd34d]">
        <div className="flex items-center gap-2 text-sm font-medium">
          <AlertTriangle className="w-4 h-4" />
          The smart card service refused to list the readers
        </div>
        <p className="mt-2 font-mono wrap-break-word">{bridge.serviceError}</p>
      </div>
    );
  } else if (ready && readers.length === 0) {
    body = (
      <div className="text-center py-8 px-6">
        <Usb className="w-10 h-10 mx-auto text-[#252a3a]" strokeWidth={1.5} />
        <p className="text-sm text-[#c0c4d4] font-medium mt-3">No reader found</p>
        <p className="text-xs text-[#6b7290] mt-1.5 leading-relaxed">
          Plug a USB reader in: it shows up here by itself. A built-in reader appears as soon as the smart card service sees it.
          {bridge?.service === false && ' The smart card service is not running — on Windows it starts when a reader is plugged in.'}
        </p>
      </div>
    );
  } else {
    body = (
      <div className="space-y-2">
        {readers.map(reader => {
          const isSelected = reader.name === pcsc.selectedReader;
          return (
            <button
              key={reader.name}
              onClick={() => onSelect(reader.name)}
              className={`w-full text-left flex items-start gap-3 p-3.5 rounded-xl border transition-colors group ${
                isSelected
                  ? 'bg-[#0d2825] border-[#14b8a6]/60'
                  : 'bg-[#161a26] border-[#252a3a] hover:border-[#14b8a6]/50 hover:bg-[#182030]'
              }`}
            >
              <div className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${reader.card === 'present' ? 'bg-[#14b8a6]/15' : 'bg-[#252a3a]/60'}`}>
                <CreditCard className={`w-[18px] h-[18px] ${reader.card === 'present' ? 'text-[#2dd4bf]' : 'text-[#6b7290]'}`} />
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="text-sm text-[#e4e6ed] font-medium wrap-break-word min-w-0">{reader.name}</span>
                  {isSelected && <CheckCircle2 className="w-4 h-4 text-[#2dd4bf] shrink-0" />}
                </div>
                {reader.card === 'present' && reader.atr ? (
                  <p className="text-[11px] font-mono text-[#6b7290] mt-1 truncate" title={spacedHex(reader.atr)}>
                    ATR {spacedHex(reader.atr)}
                  </p>
                ) : (
                  <p className="text-[11px] text-[#6b7290] mt-1">
                    {reader.card === 'empty' ? 'Pick it, then insert a SIM card' : reader.card === 'mute' ? 'Check that the card is inserted the right way' : ''}
                  </p>
                )}
              </div>
              <ReaderStatus reader={reader} />
            </button>
          );
        })}
      </div>
    );
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs" onClick={closePicker}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Select a PCSC reader"
        onClick={e => e.stopPropagation()}
        className="w-full max-w-lg max-h-[85vh] flex flex-col bg-[#12151f] border border-[#252a3a] rounded-2xl shadow-2xl shadow-black/50"
      >
        <div className="flex items-start gap-3 p-5 border-b border-[#1e2230]">
          <div className="w-10 h-10 rounded-xl bg-[#14b8a6]/10 flex items-center justify-center shrink-0">
            <CreditCard className="w-5 h-5 text-[#2dd4bf]" />
          </div>
          <div className="min-w-0 flex-1">
            <h2 className="text-base font-bold text-[#e4e6ed] tracking-tight">Select a PCSC reader</h2>
            <p className="text-xs text-[#6b7290] mt-0.5 leading-relaxed">
              Built-in and USB smart card readers of this computer. Pick one, then insert a SIM card — or pick one that already holds it.
            </p>
          </div>
          <button onClick={closePicker} title="Close" className="p-1.5 rounded-lg text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#1a1f2e] transition-colors">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 overflow-y-auto">{body}</div>

        <div className="flex items-center gap-2 px-5 py-3 border-t border-[#1e2230] text-[11px] text-[#4a5068]">
          <span className={`inline-block w-1.5 h-1.5 rounded-full ${ready ? 'bg-[#4ade80] animate-pulse' : bridgeDown || helperFailed ? 'bg-[#f87171]' : 'bg-[#fbbf24] animate-pulse'}`} />
          {ready
            ? `Live — the list follows readers and cards as they are plugged in${bridge?.platform === 'windows' ? ' (Windows smart card service)' : bridge?.platform ? ' (pcsc-lite)' : ''}`
            : bridgeDown
              ? `Retrying every ${PCSC_BRIDGE_RETRY_MS / 1000} seconds`
              : 'Waiting for the bridge'}
          <button onClick={closePicker} className="ml-auto px-3 py-1.5 rounded-lg border border-[#252a3a] text-[#8b92a8] hover:text-[#c0c4d4] hover:bg-[#1a1f2e] transition-colors text-xs">
            Cancel
          </button>
        </div>
      </div>
    </div>
  );
}
