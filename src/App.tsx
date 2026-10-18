/**
 * esipaXplorer — the page (PLAN.md §4.4): the ESipa plane, the IP plane and
 * the APDU plane in comXplorer's look, with its interaction vocabulary. Every
 * tab stays mounted and is toggled with flex / hidden, as in card-trace.
 */
import { useCallback, useState } from 'react';
import { Radio, Shield, Braces } from 'lucide-react';
import { Asn1Parser } from './components/Asn1Parser';
import { saveExportFile } from './utils/hexExporter';
import type { ExportDestination, ExportFileType } from './types';

type TabId = 'esipa' | 'proxy' | 'asn1';

/** In this order; DNS (M2), Network and APDU exchanges (M3) come later. */
const TABS: { id: TabId; label: string; icon: typeof Radio }[] = [
  { id: 'esipa', label: 'ESipa exchanges', icon: Radio },
  { id: 'proxy', label: 'Proxy', icon: Shield },
  { id: 'asn1', label: 'ASN.1 parser', icon: Braces },
];

/** The empty state of a tab, in comXplorer's words and classes. */
function EmptyState({ icon: Icon, title, hint, pulse }: { icon: typeof Radio; title: string; hint: string; pulse?: boolean }) {
  return (
    <div className="flex-1 flex items-center justify-center py-16">
      <div className="text-center max-w-md px-6">
        <Icon className={`w-16 h-16 mx-auto mb-4 text-[#252a3a] ${pulse ? 'animate-pulse' : ''}`} strokeWidth={1.5} />
        <p className="text-[#5a6078] text-lg font-medium">{title}</p>
        <p className="text-[#3a4058] text-sm mt-2">{hint}</p>
      </div>
    </div>
  );
}

function App() {
  const [activeTab, setActiveTab] = useState<TabId>('esipa');

  /** Writes an export of a tab through the save dialog (the session folder flow comes with Load session…). */
  const saveTabFile = useCallback(async (content: string, name: string, fileType: ExportFileType): Promise<ExportDestination | null> => {
    return saveExportFile(content, name, null, null, fileType);
  }, []);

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

      <div className="flex-1 flex overflow-hidden">
        <div className={`flex-1 min-w-0 ${activeTab === 'esipa' ? 'flex' : 'hidden'}`}>
          <EmptyState icon={Radio} title="No ESipa exchange yet" hint="Start the proxy and connect the eUICC — the first GetEimPackageRequest appears here by itself" />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'proxy' ? 'flex' : 'hidden'}`}>
          <EmptyState icon={Shield} title="The proxy is not running" hint="Start it from the panel on the right, or load a session folder" />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'asn1' ? 'flex' : 'hidden'}`}>
          <Asn1Parser onSaveFile={saveTabFile} />
        </div>
      </div>
    </div>
  );
}

export default App;
