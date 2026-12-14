import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Check,
  Copy,
  Download,
  ExternalLink,
  FileLock2,
  FileText,
  LifeBuoy,
  MessageSquare,
  RotateCcw,
  Send,
  ShieldAlert,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  appendIncidentDemand,
  askRecoveryCompanion,
  hashIncidentEvidence,
  investigateIncident,
} from '../services/api';
import type {
  IncidentEvidenceHashItem,
  IncidentInvestigationResult,
  IncidentScamType,
  PendingCaseUpdateProposal,
  RecoveryCompanionChatMessage,
} from '../types/kavach';


const SAMPLE_INCIDENTS: Record<
  'upi_fraud' | 'internship_fee',
  {
    scamType: IncidentScamType;
    incidentDatetime: string;
    amountInr: string;
    bankOrPlatform: string;
    victimName: string;
    suspectIdentifiers: string;
    summary: string;
  }
> = {
  upi_fraud: {
    scamType: 'upi_bank_fraud',
    incidentDatetime: '2026-12-12 22:15 IST',
    amountInr: '18500',
    bankOrPlatform: 'SBI / Google Pay',
    victimName: 'Ananya Reddy',
    suspectIdentifiers:
      'refund.verify99@okaxis, +91 9849011223, UTR 434719820411, https://sbi-kyc-refund.xyz/claim',
    summary:
      'Caller posed as marketplace buyer, sent a QR/UPI collect request claiming Rs 18,500 advance refund, and debited Rs 18,500 via UTR 434719820411.',
  },
  internship_fee: {
    scamType: 'fake_job_internship',
    incidentDatetime: '2026-12-12 19:40 IST',
    amountInr: '2499',
    bankOrPlatform: 'WhatsApp / PhonePe',
    victimName: 'Karthik Sharma',
    suspectIdentifiers:
      'hr.talentclub@ybl, +91 7011489203, https://forms.gle/msftInternPay, @campus_hr_desk, UTR 612904881203',
    summary:
      'Received WhatsApp invite for assured Microsoft-partner internship, pressured to add 5 friends and pay Rs 2,499 registration fee via PhonePe before 8 PM.',
  },
};

export const IncidentRecoveryView: React.FC = () => {
  // Feature #4: Intake Form State
  const [scamType, setScamType] = useState<IncidentScamType>('upi_bank_fraud');
  const [incidentDatetime, setIncidentDatetime] = useState('');
  const [amountInr, setAmountInr] = useState('');
  const [bankOrPlatform, setBankOrPlatform] = useState('');
  const [victimName, setVictimName] = useState('');
  const [suspectIdentifiers, setSuspectIdentifiers] = useState('');
  const [summary, setSummary] = useState('');

  const [investigating, setInvestigating] = useState(false);
  const [caseResult, setCaseResult] =
    useState<IncidentInvestigationResult | null>(null);
  const [checkedSteps, setCheckedSteps] = useState<Record<string, boolean>>({});
  const [editableDraft, setEditableDraft] = useState('');
  const [draftDirty, setDraftDirty] = useState(false);
  const [copiedDraft, setCopiedDraft] = useState(false);

  // Evidence Hash Log State
  const [evidenceLog, setEvidenceLog] = useState<IncidentEvidenceHashItem[]>(
    []
  );
  const [pastedArtifact, setPastedArtifact] = useState('');
  const [hashingBusy, setHashingBusy] = useState(false);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const evidenceFileInputRef = useRef<HTMLInputElement | null>(null);

  // AI Recovery Companion state
  const [companionMessages, setCompanionMessages] = useState<
    RecoveryCompanionChatMessage[]
  >([]);
  const [companionInput, setCompanionInput] = useState('');
  const [companionLoading, setCompanionLoading] = useState(false);
  const [companionError, setCompanionError] = useState<string | null>(null);
  const companionEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    companionEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [companionMessages, companionLoading]);

  const buildSyncedDraft = (
    baseDraft: string,
    evItems: IncidentEvidenceHashItem[],
    completedTitles: string[]
  ): string => {
    const hasEvidence = evItems.length > 0;
    const evBlock = hasEvidence
      ? evItems
          .map(
            (ev, idx) =>
              `   ${idx + 1}. ${ev.file_name} (${ev.media_type}, ${ev.size_bytes} bytes) | SHA-256: ${ev.sha256} | Logged: ${ev.recorded_at_utc}`
          )
          .join('\n')
      : '   - No SHA-256 evidence hashes have been recorded yet. Supporting evidence must be attached separately before submission.';

    const actBlock =
      completedTitles.length > 0
        ? completedTitles
            .map((act, idx) => `   ${idx + 1}. [DONE] ${act}`)
            .join('\n')
        : '   - Containment checklist initiated; complete immediate steps above.';

    const expectedDeclaration = hasEvidence
      ? 'I confirm the above facts are true to the best of my knowledge. The SHA-256 verified digital evidence files listed in Section 4 are attached for investigation.'
      : 'I confirm the above facts are true to the best of my knowledge. No SHA-256 evidence hashes have been recorded yet. Supporting evidence must be attached separately before submission.';

    let updated = baseDraft;
    if (
      updated.includes('4. SHA-256 DIGITAL EVIDENCE LOG:') &&
      updated.includes('5. KEY CONTAINMENT ACTIONS TAKEN:')
    ) {
      updated = updated.replace(
        /4\. SHA-256 DIGITAL EVIDENCE LOG:[\s\S]*?(?=\n\s*\n?5\. KEY CONTAINMENT ACTIONS TAKEN:)/,
        `4. SHA-256 DIGITAL EVIDENCE LOG:\n${evBlock}`
      );
    }
    if (
      updated.includes('5. KEY CONTAINMENT ACTIONS TAKEN:') &&
      updated.includes('6. RELIEF REQUESTED:')
    ) {
      updated = updated.replace(
        /5\. KEY CONTAINMENT ACTIONS TAKEN:[\s\S]*?(?=\n\s*\n?6\. RELIEF REQUESTED:)/,
        `5. KEY CONTAINMENT ACTIONS TAKEN:\n${actBlock}`
      );
    }
    updated = updated.replace(
      /I confirm the above facts are true to the best of my knowledge[^\n]*/g,
      expectedDeclaration
    );
    return updated;
  };

  useEffect(() => {
    if (!caseResult || draftDirty) return;
    const completedTitles = caseResult.checklist
      .filter((item) => checkedSteps[item.id])
      .map((item) => item.title);
    setEditableDraft(
      buildSyncedDraft(caseResult.complaint_draft, evidenceLog, completedTitles)
    );
  }, [caseResult, evidenceLog, checkedSteps, draftDirty]);

  const handleLoadSample = async (key: 'upi_fraud' | 'internship_fee') => {
    const sample = SAMPLE_INCIDENTS[key];
    setScamType(sample.scamType);
    setIncidentDatetime(sample.incidentDatetime);
    setAmountInr(sample.amountInr);
    setBankOrPlatform(sample.bankOrPlatform);
    setVictimName(sample.victimName);
    setSuspectIdentifiers(sample.suspectIdentifiers);
    setSummary(sample.summary);

    setInvestigating(true);
    const res = await investigateIncident({
      scam_type: sample.scamType,
      incident_datetime: sample.incidentDatetime,
      amount_inr: sample.amountInr,
      suspect_identifiers: sample.suspectIdentifiers,
      victim_name: sample.victimName,
      bank_or_platform: sample.bankOrPlatform,
      summary: sample.summary,
      evidence_hashes: evidenceLog,
      completed_actions: [],
    });
    setCaseResult(res);
    setCheckedSteps({});
    setDraftDirty(false);
    setEditableDraft(res.complaint_draft);
    setInvestigating(false);
  };

  const handleRunInvestigation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!summary.trim() && !suspectIdentifiers.trim()) return;
    const completedTitles = caseResult
      ? caseResult.checklist
          .filter((item) => checkedSteps[item.id])
          .map((item) => item.title)
      : [];
    setInvestigating(true);
    const res = await investigateIncident({
      scam_type: scamType,
      incident_datetime: incidentDatetime,
      amount_inr: amountInr || null,
      suspect_identifiers: suspectIdentifiers,
      victim_name: victimName,
      bank_or_platform: bankOrPlatform,
      summary,
      evidence_hashes: evidenceLog,
      completed_actions: completedTitles,
    });
    setCaseResult(res);
    setDraftDirty(false);
    setEditableDraft(res.complaint_draft);
    setInvestigating(false);
  };

  const handleToggleChecklist = (id: string) => {
    setCheckedSteps((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleEvidenceFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setHashingBusy(true);
    const item = await hashIncidentEvidence({ file });
    setEvidenceLog((prev) => [item, ...prev]);
    setHashingBusy(false);
  };

  const handleHashTextArtifact = async () => {
    const clean = pastedArtifact.trim();
    if (!clean) return;
    setHashingBusy(true);
    const item = await hashIncidentEvidence({
      textArtifact: clean,
      label: `Chat_SMS_Evidence_${evidenceLog.length + 1}.txt`,
    });
    setEvidenceLog((prev) => [item, ...prev]);
    setPastedArtifact('');
    setHashingBusy(false);
  };

  const handleSyncDraft = () => {
    if (!caseResult) return;
    const completedTitles = caseResult.checklist
      .filter((item) => checkedSteps[item.id])
      .map((item) => item.title);
    setEditableDraft(
      buildSyncedDraft(caseResult.complaint_draft, evidenceLog, completedTitles)
    );
    setDraftDirty(false);
  };

  const handleCopyDraft = async () => {
    const textToCopy = editableDraft || caseResult?.complaint_draft;
    if (!textToCopy) return;
    await navigator.clipboard.writeText(textToCopy);
    setCopiedDraft(true);
    setTimeout(() => setCopiedDraft(false), 1800);
  };

  const handleDownloadReport = (format: 'txt' | 'json') => {
    if (!caseResult) return;
    const currentDraft = editableDraft || caseResult.complaint_draft;
    const checklistStatus = caseResult.checklist.map((item) => ({
      id: item.id,
      priority: item.priority,
      category: item.category,
      title: item.title,
      action: item.action,
      completed: Boolean(checkedSteps[item.id]),
    }));

    const payload =
      format === 'txt'
        ? [
            currentDraft,
            '',
            '--- CONTAINMENT CHECKLIST STATUS ---',
            ...checklistStatus.map(
              (c) =>
                `[${c.completed ? 'DONE' : 'PENDING'}] (${c.priority}) ${c.title} — ${c.action}`
            ),
            '',
            '--- SHA-256 EVIDENCE LOG ---',
            ...(evidenceLog.length > 0
              ? evidenceLog.map(
                  (ev) =>
                    `${ev.recorded_at_utc} | ${ev.file_name} (${ev.size_bytes} B, ${ev.media_type}) | SHA-256: ${ev.sha256}`
                )
              : ['No external files hashed yet.']),
          ].join('\n')
        : JSON.stringify(
            {
              exported_at_utc: new Date().toISOString(),
              incident_details: {
                case_id: caseResult.case_id,
                scam_type: caseResult.scam_type,
                scam_type_label: caseResult.scam_type_label,
                incident_datetime: caseResult.incident_datetime,
                amount_inr: caseResult.amount_inr,
                bank_or_platform: caseResult.bank_or_platform,
                victim_name: victimName || null,
                urgency_level: caseResult.urgency_level,
                urgency_note: caseResult.urgency_note,
              },
              indicators: caseResult.indicators,
              timeline: caseResult.timeline,
              checklist_status: checklistStatus,
              completed_checklist_ids: checklistStatus
                .filter((c) => c.completed)
                .map((c) => c.id),
              sha256_evidence_log: evidenceLog,
              complaint_draft: currentDraft,
            },
            null,
            2
          );

    const blob = new Blob([payload], {
      type: format === 'txt' ? 'text/plain;charset=utf-8' : 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download =
      format === 'txt'
        ? `${caseResult.case_id}_Recovery_Report.txt`
        : `${caseResult.case_id}_Case_Bundle.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const completedCount = caseResult
    ? caseResult.checklist.filter((item) => checkedSteps[item.id]).length
    : 0;

  const latestCompanionSuggestions = (() => {
    const lastAssistant = [...companionMessages]
      .reverse()
      .find((m) => m.role === 'assistant' && m.response);
    if (
      lastAssistant?.response?.suggested_questions &&
      lastAssistant.response.suggested_questions.length > 0
    ) {
      return lastAssistant.response.suggested_questions;
    }
    if (caseResult) {
      return [
        'My UPI account lost money. What should I do?',
        'I already contacted 1930. What should I do next?',
        'Explain my complaint draft.',
        'Explain the extracted UPI ID and UTR.',
        'How do I preserve evidence?',
      ];
    }
    return [
      'My UPI account lost money. What should I do?',
      'What is a UTR number?',
      'How do I report a fake job offer?',
      'Someone is threatening me through WhatsApp. How should I respond?',
      'How do I preserve evidence?',
    ];
  })();

  const handleAskCompanion = async (rawQuestion?: string) => {
    const questionText = (rawQuestion ?? companionInput).trim();
    if (!questionText || companionLoading) return;
    if (!rawQuestion) {
      setCompanionInput('');
    }
    setCompanionError(null);

    const nowLabel = new Date().toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
    });
    const userMsg: RecoveryCompanionChatMessage = {
      id: `user-${Date.now()}`,
      role: 'user',
      text: questionText,
      timestamp: nowLabel,
    };
    const historySnapshot = companionMessages.slice(-6).map((m) => ({
      role: m.role,
      text: m.text,
    }));

    setCompanionMessages((prev) => [...prev, userMsg]);
    setCompanionLoading(true);

    const completedIds = caseResult
      ? caseResult.checklist
          .filter((item) => checkedSteps[item.id])
          .map((item) => item.id)
      : [];

    const { data, error } = await askRecoveryCompanion({
      question: questionText,
      case_context: caseResult,
      completed_checklist_ids: completedIds,
      evidence_hashes: evidenceLog,
      complaint_draft: editableDraft || caseResult?.complaint_draft || '',
      chat_history: historySnapshot,
    });

    setCompanionLoading(false);
    if (!data) {
      setCompanionError(
        error || 'Unable to reach AI Recovery Companion backend.'
      );
      return;
    }

    const assistantMsg: RecoveryCompanionChatMessage = {
      id: `assistant-${Date.now()}`,
      role: 'assistant',
      text: data.answer,
      timestamp: new Date().toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
      }),
      response: data,
      caseUpdateDecision: data.pending_case_update?.requires_confirmation
        ? 'pending'
        : undefined,
    };
    setCompanionMessages((prev) => [...prev, assistantMsg]);
  };

  const handleCaseUpdateDecision = async (
    msgId: string,
    proposal: PendingCaseUpdateProposal,
    confirmed: boolean
  ) => {
    if (!confirmed || !caseResult) {
      setCompanionMessages((prev) =>
        prev.map((m) =>
          m.id === msgId ? { ...m, caseUpdateDecision: 'declined' } : m
        )
      );
      return;
    }

    const completedTitles = caseResult.checklist
      .filter((item) => checkedSteps[item.id])
      .map((item) => item.title);

    const { data: updatedCase } = await appendIncidentDemand({
      existing_case: caseResult,
      additional_amount_inr: proposal.additional_amount_inr ?? null,
      demand_datetime: proposal.demand_datetime,
      demand_note: proposal.demand_note,
      additional_identifiers: proposal.additional_identifiers_text,
      victim_name: victimName.trim() || undefined,
      summary_override: caseResult.summary || summary.trim(),
      evidence_hashes: evidenceLog,
      completed_actions: completedTitles,
      confirmed: true,
    });

    setCaseResult(updatedCase);
    setDraftDirty(false);
    setCompanionMessages((prev) =>
      prev.map((m) =>
        m.id === msgId ? { ...m, caseUpdateDecision: 'confirmed' } : m
      )
    );
  };

  const handleApplySuggestedSteps = (ids: string[]) => {
    if (!ids.length) return;
    setCheckedSteps((prev) => {
      const next = { ...prev };
      for (const id of ids) {
        next[id] = true;
      }
      return next;
    });
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="kavach-card rounded-2xl border-emerald-500/25 px-5 py-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 border border-emerald-400/35 text-emerald-300 shrink-0">
            <LifeBuoy className="h-5 w-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="font-display text-lg sm:text-xl font-extrabold text-white">
                Incident &amp; Recovery Assistant
              </h1>
              <span className="rounded-full border border-emerald-400/40 bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                Case Investigation &amp; Recovery
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Extract suspect IOCs, build Golden-Hour 1930 containment plans, hash evidence (SHA-256), and export complaint drafts.
            </p>
          </div>
        </div>
      </div>

      <div className="space-y-5">
          {/* Top Grid: Intake Form + Timeline & Extracted Indicators */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* 1. Incident Intake Form */}
            <form
              onSubmit={(e) => void handleRunInvestigation(e)}
              className="lg:col-span-5 kavach-card rounded-2xl p-5 space-y-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-bold text-white">
                  1. Incident Intake Form
                </h2>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => void handleLoadSample('upi_fraud')}
                    className="inline-flex items-center gap-1 rounded-lg border border-amber-500/35 bg-amber-500/10 hover:bg-amber-500/20 px-2.5 py-1 text-[11px] font-semibold text-amber-200 transition cursor-pointer"
                  >
                    <Sparkles className="h-3 w-3" />
                    Sample UPI Fraud
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleLoadSample('internship_fee')}
                    className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/35 bg-cyan-500/10 hover:bg-cyan-500/20 px-2.5 py-1 text-[11px] font-semibold text-cyan-200 transition cursor-pointer"
                  >
                    <Sparkles className="h-3 w-3" />
                    Sample Job Trap
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] font-semibold text-slate-300 mb-1">
                    Scam Category
                  </label>
                  <select
                    value={scamType}
                    onChange={(e) =>
                      setScamType(e.target.value as IncidentScamType)
                    }
                    className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
                  >
                    <option value="upi_bank_fraud">UPI / Bank Fraud</option>
                    <option value="fake_job_internship">
                      Fake Job / Internship Fee
                    </option>
                    <option value="phishing_account_compromise">
                      Phishing / Account Compromise
                    </option>
                    <option value="impersonation_extortion">
                      Impersonation / Digital Arrest
                    </option>
                    <option value="qr_payment_scam">QR Payment / Collect Trap</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] font-semibold text-slate-300 mb-1">
                    Incident Date &amp; Time
                  </label>
                  <input
                    type="text"
                    value={incidentDatetime}
                    onChange={(e) => setIncidentDatetime(e.target.value)}
                    placeholder="e.g. 2026-12-12 22:15 IST"
                    className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] font-semibold text-slate-300 mb-1">
                    Amount Lost (INR, optional)
                  </label>
                  <input
                    type="text"
                    value={amountInr}
                    onChange={(e) => setAmountInr(e.target.value)}
                    placeholder="e.g. 18500"
                    className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] font-semibold text-slate-300 mb-1">
                    Bank / Platform (optional)
                  </label>
                  <input
                    type="text"
                    value={bankOrPlatform}
                    onChange={(e) => setBankOrPlatform(e.target.value)}
                    placeholder="e.g. SBI / Google Pay / LinkedIn"
                    className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-semibold text-slate-300 mb-1">
                  Victim / Complainant Name (optional)
                </label>
                <input
                  type="text"
                  value={victimName}
                  onChange={(e) => setVictimName(e.target.value)}
                  placeholder="Optional full name for 1930 complaint draft"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-[11px] font-semibold text-slate-300 mb-1">
                  Suspect Identifiers (UPI IDs, Phones, URLs, UTRs, Handles)
                </label>
                <textarea
                  rows={2}
                  value={suspectIdentifiers}
                  onChange={(e) => setSuspectIdentifiers(e.target.value)}
                  placeholder="Paste scammer UPI ID, phone, phishing link, @handle, or 12-digit UTR..."
                  className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-[11px] font-semibold text-slate-300 mb-1">
                  What Happened (Incident Summary)
                </label>
                <textarea
                  rows={3}
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  placeholder="Briefly describe how the scam occurred, any OTP/QR/link clicked, and payment steps..."
                  className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={
                  investigating || (!summary.trim() && !suspectIdentifiers.trim())
                }
                className="w-full flex items-center justify-center gap-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-45 px-4 py-2.5 text-xs font-bold text-slate-950 transition cursor-pointer"
              >
                <ShieldAlert className="h-4 w-4" />
                {investigating
                  ? 'Building Investigation & Recovery Plan...'
                  : 'Investigate & Generate Recovery Plan'}
              </button>
            </form>

            {/* 2. Structured Timeline & Extracted Indicators */}
            <div className="lg:col-span-7 kavach-card rounded-2xl p-5 space-y-4">
              {caseResult ? (
                <>
                  {caseResult.backendError && (
                    <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                      {caseResult.backendError}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
                    <div>
                      <div className="font-mono text-[11px] text-cyan-300 font-bold">
                        {caseResult.case_id} • {caseResult.scam_type_label}
                      </div>
                      <h2 className="text-base font-extrabold text-white mt-0.5">
                        2. Structured Timeline &amp; Extracted Indicators
                      </h2>
                    </div>

                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-[11px] font-bold ${
                        caseResult.urgency_level === 'CRITICAL'
                          ? 'border-red-500/45 bg-red-500/15 text-red-300'
                          : caseResult.urgency_level === 'HIGH'
                            ? 'border-amber-500/45 bg-amber-500/15 text-amber-300'
                            : 'border-cyan-400/35 bg-cyan-500/15 text-cyan-300'
                      }`}
                    >
                      <AlertTriangle className="h-3.5 w-3.5" />
                      URGENCY: {caseResult.urgency_level}
                    </span>
                  </div>

                  <p className="rounded-xl border border-slate-800 bg-slate-950/80 px-3.5 py-2.5 text-xs text-slate-200 leading-relaxed">
                    {caseResult.urgency_note}
                  </p>

                  {/* Extracted Indicators */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                    <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3 space-y-1">
                      <div className="text-[10px] font-mono uppercase text-amber-300">
                        UPI IDs &amp; UTRs
                      </div>
                      <div className="font-mono text-[11px] text-slate-200 break-all">
                        {[
                          ...caseResult.indicators.upi_ids,
                          ...caseResult.indicators.utrs.map((u) => `UTR:${u}`),
                        ].join(' • ') || 'None detected'}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3 space-y-1">
                      <div className="text-[10px] font-mono uppercase text-cyan-300">
                        Phones, URLs &amp; Handles
                      </div>
                      <div className="font-mono text-[11px] text-slate-200 break-all">
                        {[
                          ...caseResult.indicators.phones,
                          ...caseResult.indicators.urls,
                          ...caseResult.indicators.emails,
                          ...caseResult.indicators.handles,
                        ].join(' • ') || 'None detected'}
                      </div>
                    </div>
                  </div>

                  {/* Timeline */}
                  <div className="space-y-2">
                    <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 font-bold">
                      Incident Timeline
                    </div>
                    <div className="space-y-2">
                      {caseResult.timeline.map((ev) => (
                        <div
                          key={ev.step}
                          className="flex items-start gap-3 rounded-xl border border-slate-800/90 bg-slate-950/70 px-3.5 py-2.5"
                        >
                          <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-cyan-500/15 border border-cyan-400/35 font-mono text-[11px] font-bold text-cyan-300">
                            {ev.step}
                          </span>
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-xs font-bold text-white">
                                {ev.title}
                              </span>
                              <span className="font-mono text-[10px] text-slate-400">
                                {ev.time_label}
                              </span>
                            </div>
                            <p className="text-xs text-slate-300 mt-0.5 leading-relaxed">
                              {ev.detail}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              ) : (
                <div className="py-20 text-center space-y-2.5">
                  <LifeBuoy className="h-9 w-9 text-emerald-400/50 mx-auto" />
                  <h3 className="text-sm font-bold text-white">
                    Start an Incident Investigation
                  </h3>
                  <p className="text-xs text-slate-400 max-w-md mx-auto">
                    Fill the intake form or click <strong className="text-amber-200">Sample UPI Fraud</strong> / <strong className="text-cyan-200">Sample Job Trap</strong> to extract IOCs, generate an interactive recovery checklist, and build a ready-to-file 1930 complaint draft.
                  </p>
                </div>
              )}
            </div>
          </div>

          {/* AI Recovery Companion (Conversational, Context-Aware & RAG-Grounded Guide) */}
          <div className="kavach-card rounded-2xl border-violet-500/35 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 pb-3.5">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-violet-500/15 border border-violet-400/35 text-violet-300 shrink-0">
                  <Bot className="h-4 w-4" />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-sm font-bold text-white">
                      AI Recovery Companion
                    </h2>
                    <span className="rounded-full border border-violet-400/35 bg-violet-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-violet-200">
                      {caseResult
                        ? `Context: ${caseResult.case_id} • ${completedCount}/${caseResult.checklist.length} done`
                        : 'General Cyber Safety Mode'}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    Official-source RAG guidance grounded in cybercrime.gov.in, I4C/1930, NPCI, RBI, and Sanchar Saathi — aware of your case indicators and recovery progress.
                  </p>
                </div>
              </div>

              {companionMessages.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setCompanionMessages([]);
                    setCompanionError(null);
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 hover:border-violet-400/40 px-2.5 py-1 text-[11px] text-slate-300 hover:text-white transition cursor-pointer"
                >
                  <RotateCcw className="h-3 w-3" />
                  Clear Chat
                </button>
              )}
            </div>

            {/* Suggested Questions */}
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="inline-flex items-center gap-1 text-[10px] font-mono uppercase text-violet-300 mr-1">
                <MessageSquare className="h-3 w-3" />
                Suggested:
              </span>
              {latestCompanionSuggestions.map((q) => (
                <button
                  key={q}
                  type="button"
                  disabled={companionLoading}
                  onClick={() => void handleAskCompanion(q)}
                  className="rounded-lg border border-violet-500/30 bg-violet-500/10 hover:bg-violet-500/20 disabled:opacity-50 px-2.5 py-1 text-[11px] text-violet-200 transition cursor-pointer text-left"
                >
                  {q}
                </button>
              ))}
            </div>

            {/* Chat History */}
            <div className="max-h-96 overflow-y-auto space-y-3 rounded-xl border border-slate-800/90 bg-slate-950/75 p-3.5">
              {companionMessages.length === 0 ? (
                <div className="py-6 text-center space-y-1.5">
                  <p className="text-xs font-medium text-slate-300">
                    Ask a cyber-recovery question, verify official reporting steps, or ask about your complaint draft &amp; UTR.
                  </p>
                  <p className="text-[11px] text-slate-500">
                    KavachNet never guarantees refunds, never requests OTP/UPI PIN/passwords, and distinguishes verified official sources from general advice.
                  </p>
                </div>
              ) : (
                companionMessages.map((msg) =>
                  msg.role === 'user' ? (
                    <div key={msg.id} className="flex justify-end">
                      <div className="max-w-[85%] rounded-2xl rounded-tr-sm border border-violet-500/40 bg-violet-600/25 px-3.5 py-2 text-xs text-white">
                        <div className="text-[10px] font-mono text-violet-300 mb-0.5">
                          You • {msg.timestamp}
                        </div>
                        <p className="leading-relaxed">{msg.text}</p>
                      </div>
                    </div>
                  ) : (
                    <div key={msg.id} className="flex justify-start">
                      <div className="w-full max-w-[95%] rounded-2xl rounded-tl-sm border border-slate-800 bg-slate-900/90 p-3.5 space-y-2.5 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[10px] font-bold uppercase text-violet-300">
                              AI Recovery Companion • {msg.timestamp}
                            </span>
                            {msg.response && (
                              <span
                                className={`rounded px-1.5 py-0.5 font-mono text-[9px] font-bold ${
                                  msg.response.urgency_priority === 'IMMEDIATE'
                                    ? 'bg-red-500/15 text-red-300 border border-red-500/35'
                                    : msg.response.urgency_priority === 'HIGH'
                                      ? 'bg-amber-500/15 text-amber-300 border border-amber-500/35'
                                      : 'bg-violet-500/15 text-violet-200 border border-violet-500/35'
                                }`}
                              >
                                {msg.response.urgency_priority}
                              </span>
                            )}
                          </div>
                          {msg.response?.context_used.has_active_case && (
                            <span className="font-mono text-[10px] text-slate-400">
                              {msg.response.context_used.case_id} •{' '}
                              {msg.response.context_used.completed_steps_count}{' '}
                              done /{' '}
                              {msg.response.context_used.pending_steps_count}{' '}
                              pending
                            </span>
                          )}
                        </div>

                        <p className="text-slate-100 leading-relaxed">
                          {msg.text}
                        </p>

                        {msg.response?.suggested_completed_ids &&
                          msg.response.suggested_completed_ids.length > 0 &&
                          caseResult && (
                            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-[11px]">
                              <span className="text-emerald-200">
                                Detected completed action from your message — sync with Checklist?
                              </span>
                              <button
                                type="button"
                                onClick={() =>
                                  handleApplySuggestedSteps(
                                    msg.response?.suggested_completed_ids || []
                                  )
                                }
                                className="rounded-md bg-emerald-600 hover:bg-emerald-500 px-2.5 py-1 text-[10px] font-bold text-white transition cursor-pointer"
                              >
                                Mark Step Done
                              </button>
                            </div>
                          )}

                        {msg.response?.pending_case_update?.requires_confirmation &&
                          caseResult && (
                            <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11px] space-y-2">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-semibold text-amber-200">
                                  Append Follow-Up Demand to {caseResult.case_id}?
                                </span>
                                {msg.caseUpdateDecision === 'confirmed' ? (
                                  <span className="rounded bg-emerald-500/20 border border-emerald-400/40 px-2 py-0.5 text-[10px] font-mono text-emerald-300">
                                    Appended to Case &amp; Timeline
                                  </span>
                                ) : msg.caseUpdateDecision === 'declined' ? (
                                  <span className="rounded bg-slate-800 border border-slate-600 px-2 py-0.5 text-[10px] font-mono text-slate-300">
                                    Declined — Original Case Unchanged
                                  </span>
                                ) : null}
                              </div>
                              <p className="text-slate-200/90">
                                {msg.response.pending_case_update.proposed_timeline_entry.title}:{' '}
                                {msg.response.pending_case_update.proposed_timeline_entry.detail}
                              </p>
                              {msg.caseUpdateDecision === 'pending' && (
                                <div className="flex flex-wrap items-center gap-2">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      handleCaseUpdateDecision(
                                        msg.id,
                                        msg.response!.pending_case_update!,
                                        true
                                      )
                                    }
                                    className="rounded-md bg-amber-500 hover:bg-amber-400 px-2.5 py-1 text-[10px] font-bold text-slate-950 transition cursor-pointer"
                                  >
                                    Confirm &amp; Append to Case
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      handleCaseUpdateDecision(
                                        msg.id,
                                        msg.response!.pending_case_update!,
                                        false
                                      )
                                    }
                                    className="rounded-md border border-slate-600 bg-slate-900 hover:bg-slate-800 px-2.5 py-1 text-[10px] font-semibold text-slate-200 transition cursor-pointer"
                                  >
                                    Decline (Keep Original)
                                  </button>
                                </div>
                              )}
                            </div>
                          )}

                        {msg.response &&
                          msg.response.action_steps.length > 0 && (
                            <div className="rounded-lg border border-violet-500/20 bg-violet-500/5 p-2.5 space-y-1">
                              <div className="text-[10px] font-mono uppercase font-bold text-violet-300">
                                Recommended Action Steps
                              </div>
                              <ol className="list-decimal list-inside space-y-1 text-[11px] text-slate-200 leading-relaxed">
                                {msg.response.action_steps.map((st, idx) => (
                                  <li key={idx}>{st}</li>
                                ))}
                              </ol>
                            </div>
                          )}

                        {msg.response?.information_unavailable && (
                          <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
                            <strong>Verified Source Notice:</strong> Specific official policy details for this query are unavailable in KavachNet&apos;s local KB — verify directly on official bank/government portals.
                          </div>
                        )}

                        {msg.response &&
                          msg.response.missing_case_info.length > 0 && (
                            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 space-y-1">
                              <div className="text-[10px] font-mono uppercase text-amber-300">
                                Missing Case Details Needed
                              </div>
                              <ul className="space-y-0.5 text-[11px] text-amber-200/90">
                                {msg.response.missing_case_info.map(
                                  (m, idx) => (
                                    <li key={idx}>• {m}</li>
                                  )
                                )}
                              </ul>
                            </div>
                          )}

                        {msg.response &&
                          msg.response.verified_sources.length > 0 && (
                            <div className="space-y-1.5">
                              <div className="text-[10px] font-mono uppercase text-cyan-300 font-bold">
                                Verified Official Sources (RAG)
                              </div>
                              <div className="flex flex-wrap gap-1.5">
                                {msg.response.verified_sources.map((src) => (
                                  <a
                                    key={src.id}
                                    href={src.url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/30 bg-cyan-500/10 hover:bg-cyan-500/20 px-2 py-1 text-[10px] text-cyan-200 transition"
                                  >
                                    <span className="font-semibold">
                                      {src.organization}
                                    </span>
                                    <span className="text-slate-400">
                                      ({src.last_verified})
                                    </span>
                                    <ExternalLink className="h-2.5 w-2.5 shrink-0" />
                                  </a>
                                ))}
                              </div>
                            </div>
                          )}

                        {msg.response &&
                          msg.response.general_guidance_notes.length > 0 && (
                            <div className="text-[11px] text-slate-400 space-y-0.5">
                              {msg.response.general_guidance_notes.map(
                                (gn, idx) => (
                                  <div key={idx}>• General Guidance: {gn}</div>
                                )
                              )}
                            </div>
                          )}

                        {msg.response?.safety_notice && (
                          <div className="border-t border-slate-800/80 pt-1.5 text-[10px] text-slate-400">
                            {msg.response.safety_notice}
                          </div>
                        )}
                      </div>
                    </div>
                  )
                )
              )}

              {companionLoading && (
                <div className="rounded-xl border border-violet-500/30 bg-violet-500/10 px-3 py-2 text-xs text-violet-200 font-mono">
                  Retrieving official cybercrime guidance &amp; checking case progress...
                </div>
              )}
              <div ref={companionEndRef} />
            </div>

            {companionError && (
              <div className="rounded-xl border border-red-500/40 bg-red-500/10 px-3.5 py-2 text-xs text-red-200">
                {companionError}
              </div>
            )}

            {/* Message Input */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleAskCompanion();
              }}
              className="flex items-center gap-2"
            >
              <input
                type="text"
                value={companionInput}
                onChange={(e) => setCompanionInput(e.target.value)}
                placeholder="Ask e.g. 'I already contacted 1930. What next?', 'Explain my complaint draft', or 'What is a UTR number?'..."
                className="flex-1 rounded-xl border border-slate-700 bg-slate-950/90 px-3.5 py-2.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-violet-400 focus:outline-none"
              />
              <button
                type="submit"
                disabled={companionLoading || !companionInput.trim()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-violet-600 hover:bg-violet-500 disabled:opacity-50 px-4 py-2.5 text-xs font-bold text-white transition cursor-pointer shrink-0"
              >
                <Send className="h-3.5 w-3.5" />
                {companionLoading ? 'Sending...' : 'Ask'}
              </button>
            </form>
          </div>

          {/* 3. Interactive Containment Checklist & 4. SHA-256 Evidence Log */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* Containment & Recovery Checklist */}
            <div className="lg:col-span-6 kavach-card rounded-2xl p-5 space-y-3.5">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-bold text-white">
                  3. First-Hour Containment &amp; Recovery Checklist
                </h2>
                {caseResult && (
                  <span className="font-mono text-[11px] text-emerald-300">
                    {completedCount}/{caseResult.checklist.length} completed
                  </span>
                )}
              </div>

              {caseResult ? (
                <div className="space-y-2.5">
                  {caseResult.checklist.map((item) => {
                    const checked = Boolean(checkedSteps[item.id]);
                    return (
                      <label
                        key={item.id}
                        className={`flex items-start gap-3 rounded-xl border p-3 transition cursor-pointer ${
                          checked
                            ? 'border-emerald-500/35 bg-emerald-500/5'
                            : 'border-slate-800 bg-slate-950/75 hover:border-slate-700'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => handleToggleChecklist(item.id)}
                          className="mt-1 h-4 w-4 rounded accent-emerald-500 cursor-pointer"
                        />
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span
                              className={`text-xs font-bold ${
                                checked
                                  ? 'line-through text-emerald-200/80'
                                  : 'text-white'
                              }`}
                            >
                              {item.title}
                            </span>
                            <span
                              className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                                item.priority === 'IMMEDIATE'
                                  ? 'bg-red-500/15 text-red-300 border border-red-500/35'
                                  : item.priority === 'HIGH'
                                    ? 'bg-amber-500/15 text-amber-300 border border-amber-500/35'
                                    : 'bg-slate-800 text-slate-300'
                              }`}
                            >
                              {item.priority}
                            </span>
                          </div>
                          <p className="text-xs text-slate-300 leading-relaxed">
                            {item.action}
                          </p>
                        </div>
                      </label>
                    );
                  })}
                </div>
              ) : (
                <p className="text-xs text-slate-400 py-6 text-center">
                  Run an investigation above to generate a scam-specific containment checklist (1930, bank freeze, NCRP, Chakshu).
                </p>
              )}
            </div>

            {/* SHA-256 Evidence Log */}
            <div className="lg:col-span-6 kavach-card rounded-2xl p-5 space-y-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-bold text-white flex items-center gap-2">
                  <FileLock2 className="h-4 w-4 text-emerald-400" />
                  4. SHA-256 Evidence Log
                </h2>
                <button
                  type="button"
                  disabled={hashingBusy}
                  onClick={() => evidenceFileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/35 bg-cyan-500/10 hover:bg-cyan-500/20 px-2.5 py-1.5 text-[11px] font-semibold text-cyan-200 transition cursor-pointer"
                >
                  <Upload className="h-3.5 w-3.5" />
                  Hash File (Image / PDF / Log)
                </button>
                <input
                  ref={evidenceFileInputRef}
                  type="file"
                  accept="image/*,.pdf,.txt,.log,.csv,.json"
                  onChange={(e) => void handleEvidenceFile(e)}
                  className="sr-only"
                />
              </div>

              <div className="flex gap-2">
                <input
                  type="text"
                  value={pastedArtifact}
                  onChange={(e) => setPastedArtifact(e.target.value)}
                  placeholder="Or paste bank SMS, UTR text, or scammer chat snippet to SHA-256 hash..."
                  className="flex-1 rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
                <button
                  type="button"
                  disabled={hashingBusy || !pastedArtifact.trim()}
                  onClick={() => void handleHashTextArtifact()}
                  className="rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-45 px-3 py-2 text-xs font-semibold text-white transition cursor-pointer shrink-0"
                >
                  Hash Text
                </button>
              </div>

              {evidenceLog.length > 0 ? (
                <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                  {evidenceLog.map((ev, idx) => (
                    <div
                      key={`${ev.sha256}-${idx}`}
                      className="rounded-xl border border-slate-800 bg-slate-950/80 p-3 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-semibold text-white truncate">
                          {ev.file_name}
                        </span>
                        <span className="font-mono text-[10px] text-slate-400 shrink-0">
                          {ev.size_bytes} B • {ev.recorded_at_utc}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2 rounded-lg bg-slate-900 px-2.5 py-1.5 border border-slate-800">
                        <span className="font-mono text-[10px] text-emerald-300 truncate">
                          {ev.sha256}
                        </span>
                        <button
                          type="button"
                          onClick={async () => {
                            await navigator.clipboard.writeText(ev.sha256);
                            setCopiedHash(ev.sha256);
                            setTimeout(() => setCopiedHash(null), 1500);
                          }}
                          className="text-[10px] font-mono text-cyan-300 hover:text-cyan-200 shrink-0 cursor-pointer"
                        >
                          {copiedHash === ev.sha256 ? 'Copied' : 'Copy'}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-400 py-6 text-center">
                  Upload screenshots, PDFs, or paste chat/SMS text to compute tamper-evident SHA-256 digests in memory (not stored on disk).
                </p>
              )}
            </div>
          </div>

          {/* 5. Ready-to-File Complaint Draft & Case Export */}
          {caseResult && (
            <div className="kavach-card rounded-2xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <FileText className="h-4 w-4 text-cyan-400" />
                    <h2 className="text-sm font-bold text-white">
                      5. Ready-to-File Complaint Draft &amp; Case Export
                    </h2>
                  </div>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    Editable 1930 / NCRP &amp; bank dispute draft — automatically embeds logged SHA-256 evidence hashes and completed containment steps.
                  </p>
                </div>

                <div className="flex flex-wrap gap-2">
                  {draftDirty && (
                    <button
                      type="button"
                      onClick={handleSyncDraft}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-amber-400/35 bg-amber-500/10 hover:bg-amber-500/20 px-3 py-1.5 text-xs font-semibold text-amber-200 transition cursor-pointer"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      Sync Evidence &amp; Actions
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void handleCopyDraft()}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-400/35 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition cursor-pointer"
                  >
                    {copiedDraft ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        Copy Draft
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownloadReport('txt')}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-400/35 bg-emerald-500/15 hover:bg-emerald-500/25 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Download Report (.txt)
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownloadReport('json')}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 hover:border-cyan-400/40 px-3 py-1.5 text-xs font-semibold text-slate-200 transition cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Download Case Bundle (.json)
                  </button>
                </div>
              </div>

              <textarea
                rows={18}
                value={editableDraft}
                onChange={(e) => {
                  setEditableDraft(e.target.value);
                  setDraftDirty(true);
                }}
                aria-label="Editable Cybercrime Complaint Draft"
                className="w-full rounded-xl border border-slate-800 bg-slate-950/90 p-4 font-mono text-[11px] sm:text-xs text-slate-200 leading-relaxed focus:border-cyan-400/60 focus:outline-none resize-y"
              />
            </div>
          )}
      </div>
    </div>
  );
};
