import { useState } from 'react';
import { EmergencySosModal } from './components/EmergencySosModal';
import { LayoutShell } from './components/LayoutShell';
import { Report1930Modal } from './components/Report1930Modal';
import {
  INITIAL_EVIDENCE_VAULT,
  INITIAL_TRUSTED_CONTACTS,
  SHIELD_ENGINES,
} from './data/presets';
import { ContactsView } from './pages/ContactsView';
import { DashboardView } from './pages/DashboardView';
import { IncidentRecoveryView } from './pages/IncidentRecoveryView';
import { ScannerView } from './pages/ScannerView';
import {
  createEvidenceRecord,
  dispatchFamilySos,
} from './services/api';
import type {
  EvidenceRecord,
  NavView,
  ScannerTab,
  TrustedContact,
  UnifiedScanResult,
} from './types/kavach';

export function App() {
  const [activeView, setActiveView] = useState<NavView>('dashboard');
  const [scannerTab, setScannerTab] = useState<ScannerTab>('nlp');

  const [evidenceRecords, setEvidenceRecords] = useState<EvidenceRecord[]>(
    INITIAL_EVIDENCE_VAULT
  );
  const [contacts, setContacts] = useState<TrustedContact[]>(
    INITIAL_TRUSTED_CONTACTS
  );

  const [sosModalOpen, setSosModalOpen] = useState(false);
  const [reportModalRecord, setReportModalRecord] =
    useState<EvidenceRecord | null>(null);

  const handleLaunchScanner = (tab: ScannerTab) => {
    setScannerTab(tab);
    setActiveView('scanner');
  };

  const handleOpenAssistant = () => {
    setActiveView('assistant');
  };

  const handleSaveScanToVault = async (result: UnifiedScanResult) => {
    const category =
      result.modality === 'NLP & URL'
        ? result.detectedCategory
        : result.modality === 'Voice Guard'
          ? `Voice Impersonation (${result.claimedAgency})`
          : `Visual & QR Threat (${result.detectedTrapType || result.fileName})`;

    const record = await createEvidenceRecord({
      threatCategory: category,
      sourceModality: result.modality,
      riskScore: result.riskScore,
      verdict: result.verdict,
      summary: result.summary,
      scammerArtifacts: result.extractedIndicators,
      timeline: [
        `Scanned via KavachNet ${result.modality} engine.`,
        `Unified Risk Fusion Score computed: ${result.riskScore}/100 (${result.verdict}).`,
        'Evidence payload cryptographically sealed with SHA-256 digest.',
      ],
    });

    setEvidenceRecords((prev) => [record, ...prev]);
  };

  const handleEscalateToCopilot = (_result: UnifiedScanResult) => {
    setActiveView('assistant');
  };

  const handleTriggerFamilySos = async (reason: string) => {
    const active = contacts.filter((c) => c.notifyOnCritical);
    const res = await dispatchFamilySos(
      active.map((c) => ({ name: c.name, phone: c.phone })),
      reason
    );
    setContacts((prev) =>
      prev.map((c) =>
        c.notifyOnCritical ? { ...c, lastAlertedAt: res.timestampUtc } : c
      )
    );
  };

  const handleMarkReported = (id: string) => {
    setEvidenceRecords((prev) =>
      prev.map((r) => (r.id === id ? { ...r, reportedTo1930: true } : r))
    );
    setReportModalRecord((prev) =>
      prev && prev.id === id ? { ...prev, reportedTo1930: true } : prev
    );
  };

  const handleAddContact = (newContact: Omit<TrustedContact, 'id'>) => {
    setContacts((prev) => [
      { ...newContact, id: `fam-${Date.now()}` },
      ...prev,
    ]);
  };

  const handleToggleNotify = (id: string) => {
    setContacts((prev) =>
      prev.map((c) =>
        c.id === id ? { ...c, notifyOnCritical: !c.notifyOnCritical } : c
      )
    );
  };

  const handleRemoveContact = (id: string) => {
    setContacts((prev) => prev.filter((c) => c.id !== id));
  };

  return (
    <LayoutShell
      activeView={activeView}
      onSelectView={setActiveView}
      onOpenEmergencySos={() => setSosModalOpen(true)}
    >
      {activeView === 'dashboard' && (
        <DashboardView
          safetyScore={92}
          engines={SHIELD_ENGINES}
          recentEvidence={evidenceRecords}
          onOpenAssistant={handleOpenAssistant}
          onLaunchScanner={handleLaunchScanner}
          onInspectRecord={(rec) => setReportModalRecord(rec)}
        />
      )}

      {activeView === 'scanner' && (
        <ScannerView
          activeTab={scannerTab}
          onChangeTab={setScannerTab}
          onSaveToVault={handleSaveScanToVault}
          onEscalateToCopilot={handleEscalateToCopilot}
        />
      )}

      {activeView === 'assistant' && <IncidentRecoveryView />}

      {activeView === 'contacts' && (
        <ContactsView
          contacts={contacts}
          onAddContact={handleAddContact}
          onToggleNotify={handleToggleNotify}
          onRemoveContact={handleRemoveContact}
          onTestAlertAll={() =>
            handleTriggerFamilySos('Manual test broadcast from Contacts view')
          }
        />
      )}

      <EmergencySosModal
        isOpen={sosModalOpen}
        onClose={() => setSosModalOpen(false)}
        contacts={contacts}
        onTriggerFamilySos={handleTriggerFamilySos}
        onOpenCopilot={handleOpenAssistant}
        onOpenVault={handleOpenAssistant}
      />

      <Report1930Modal
        record={reportModalRecord}
        onClose={() => setReportModalRecord(null)}
        onMarkReported={handleMarkReported}
      />
    </LayoutShell>
  );
}

export default App;
