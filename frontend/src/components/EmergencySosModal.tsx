import React, { useState } from 'react';
import {
  AlertOctagon,
  CheckCircle2,
  ExternalLink,
  MessageSquareWarning,
  PhoneCall,
  Send,
  ShieldAlert,
  X,
} from 'lucide-react';
import type { TrustedContact } from '../types/kavach';

interface EmergencySosModalProps {
  isOpen: boolean;
  onClose: () => void;
  contacts: TrustedContact[];
  onTriggerFamilySos: (reason: string) => Promise<void>;
  onOpenCopilot: () => void;
  onOpenVault: () => void;
}

export const EmergencySosModal: React.FC<EmergencySosModalProps> = ({
  isOpen,
  onClose,
  contacts,
  onTriggerFamilySos,
  onOpenCopilot,
  onOpenVault,
}) => {
  const [sosSent, setSosSent] = useState(false);
  const [sending, setSending] = useState(false);

  if (!isOpen) return null;

  const activeContacts = contacts.filter((c) => c.notifyOnCritical);

  const handleBroadcast = async () => {
    setSending(true);
    await onTriggerFamilySos(
      'User activated Emergency 1930 SOS from KavachNet Command Center'
    );
    setSending(false);
    setSosSent(true);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-md p-4">
      <div className="kavach-card w-full max-w-2xl rounded-2xl border-red-500/40 shadow-2xl shadow-red-950/50 overflow-hidden">
        <div className="flex items-center justify-between border-b border-red-500/25 bg-red-500/10 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-red-500/20 text-red-400 border border-red-500/35">
              <AlertOctagon className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-white">
                Emergency 1930 Cybercrime SOS
              </h2>
              <p className="text-xs text-red-200/80">
                Indian Cybercrime Coordination Centre (I4C) Golden-Hour Response
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white transition"
            aria-label="Close SOS modal"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="p-6 space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="rounded-xl border border-red-500/30 bg-red-950/25 p-4">
              <div className="flex items-center gap-2 text-red-400 font-semibold text-sm">
                <PhoneCall className="h-4 w-4" />
                <span>National Cybercrime Helpline</span>
              </div>
              <div className="mt-2 font-mono text-3xl font-bold text-white tracking-wider">
                1930
              </div>
              <p className="mt-1 text-xs text-slate-300 leading-relaxed">
                Call within the <strong>first 2 hours (Golden Hour)</strong> to
                trigger NPCI/Bank lien marking &amp; freeze mule accounts.
              </p>
              <a
                href="tel:1930"
                className="mt-3 inline-flex items-center gap-2 rounded-lg bg-red-600 hover:bg-red-500 px-3.5 py-2 text-xs font-semibold text-white transition"
              >
                <PhoneCall className="h-3.5 w-3.5" />
                Dial 1930 Now
              </a>
            </div>

            <div className="rounded-xl border border-cyan-500/25 bg-slate-900/70 p-4">
              <div className="flex items-center gap-2 text-cyan-400 font-semibold text-sm">
                <ShieldAlert className="h-4 w-4" />
                <span>Official NCRP Reporting Portal</span>
              </div>
              <div className="mt-2 font-mono text-sm font-semibold text-cyan-200">
                cybercrime.gov.in
              </div>
              <p className="mt-1.5 text-xs text-slate-300 leading-relaxed">
                Attach your KavachNet SHA-256 Evidence Vault PDF, UTR numbers,
                and scammer UPI/phone identifiers.
              </p>
              <div className="mt-3 flex flex-wrap gap-2">
                <a
                  href="https://cybercrime.gov.in"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-1.5 text-xs font-medium text-cyan-300 transition"
                >
                  Open NCRP <ExternalLink className="h-3 w-3" />
                </a>
                <button
                  onClick={() => {
                    onClose();
                    onOpenVault();
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 transition"
                >
                  Open 1930 Vault
                </button>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-amber-500/25 bg-amber-500/5 p-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-amber-300">
                  Instant Family Guardian SOS ({activeContacts.length} active contacts)
                </h3>
                <p className="text-xs text-slate-300 mt-0.5">
                  Break scammer isolation: sends an automated high-priority SMS
                  &amp; email alert to your trusted contacts right now.
                </p>
              </div>
              <button
                onClick={handleBroadcast}
                disabled={sending || sosSent}
                className={`inline-flex items-center justify-center gap-2 rounded-xl px-4 py-2.5 text-xs font-semibold transition shrink-0 ${
                  sosSent
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                    : 'bg-amber-500 hover:bg-amber-400 text-slate-950'
                }`}
              >
                {sosSent ? (
                  <>
                    <CheckCircle2 className="h-4 w-4" />
                    SOS Sent to {activeContacts.length} Contacts
                  </>
                ) : (
                  <>
                    <Send className="h-4 w-4" />
                    {sending ? 'Dispatching...' : 'Broadcast Family SOS'}
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-slate-800">
            <button
              onClick={() => {
                onClose();
                onOpenCopilot();
              }}
              className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/35 bg-cyan-500/10 hover:bg-cyan-500/20 px-4 py-2 text-xs font-semibold text-cyan-300 transition"
            >
              <MessageSquareWarning className="h-4 w-4" />
              Switch to Live Scam Co-Pilot (English / తెలుగు)
            </button>
            <button
              onClick={onClose}
              className="rounded-xl bg-slate-800 hover:bg-slate-700 px-4 py-2 text-xs font-medium text-slate-200 transition"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
