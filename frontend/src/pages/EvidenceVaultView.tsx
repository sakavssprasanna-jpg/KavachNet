import React, { useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  FileLock2,
  FileText,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import type { EvidenceRecord, VerdictLevel } from '../types/kavach';

interface EvidenceVaultViewProps {
  records: EvidenceRecord[];
  onGenerateReport: (record: EvidenceRecord) => void;
}

export const EvidenceVaultView: React.FC<EvidenceVaultViewProps> = ({
  records,
  onGenerateReport,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | VerdictLevel>('ALL');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const filtered = records.filter((rec) => {
    const matchesVerdict =
      verdictFilter === 'ALL' || rec.verdict === verdictFilter;
    const q = searchQuery.trim().toLowerCase();
    const matchesSearch =
      !q ||
      rec.id.toLowerCase().includes(q) ||
      rec.threatCategory.toLowerCase().includes(q) ||
      rec.sha256Hash.toLowerCase().includes(q);
    return matchesVerdict && matchesSearch;
  });

  const handleCopyHash = async (id: string, hash: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1800);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-white">
            Tamper-Proof Evidence Vault &amp; 1930 Recovery
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Cryptographically sealed SHA-256 incident bundles ready for NCRP
            (cybercrime.gov.in) &amp; Helpline 1930 submission.
          </p>
        </div>

        <div className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2 text-xs font-semibold text-emerald-300 self-start">
          <ShieldCheck className="h-4 w-4" />
          <span>{records.length} Sealed Forensic Bundles</span>
        </div>
      </div>

      {/* Filters & Search */}
      <div className="kavach-card rounded-2xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search Incident ID, threat category, or SHA-256 digest..."
            className="w-full rounded-xl border border-slate-700 bg-slate-950/80 pl-10 pr-4 py-2 text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap gap-1.5">
          {(['ALL', 'CRITICAL SCAM', 'SUSPICIOUS', 'SAFE'] as const).map(
            (lvl) => (
              <button
                key={lvl}
                onClick={() => setVerdictFilter(lvl)}
                className={`rounded-lg px-3 py-1.5 text-[11px] font-semibold border transition cursor-pointer ${
                  verdictFilter === lvl
                    ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-200'
                    : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {lvl}
              </button>
            )
          )}
        </div>
      </div>

      {/* Evidence Records List */}
      <div className="space-y-4">
        {filtered.map((rec) => (
          <div
            key={rec.id}
            className="kavach-card kavach-card-hover rounded-2xl p-5 space-y-4"
          >
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="font-mono text-sm font-bold text-cyan-300">
                    {rec.id}
                  </span>
                  <SeverityBadge verdict={rec.verdict} size="md" />
                  <span className="rounded-md bg-slate-900 border border-slate-700 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                    Risk: {rec.riskScore}/100
                  </span>
                  <span className="text-xs text-slate-400">
                    {rec.sourceModality}
                  </span>
                  {rec.reportedTo1930 && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 border border-emerald-500/35 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
                      <CheckCircle2 className="h-3 w-3" />
                      1930 Reported
                    </span>
                  )}
                </div>
                <h2 className="text-base font-bold text-white">
                  {rec.threatCategory}
                </h2>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {rec.summary}
                </p>
              </div>

              <div className="flex flex-col sm:flex-row lg:flex-col items-start sm:items-center lg:items-end gap-2 shrink-0">
                <span className="font-mono text-xs text-slate-400">
                  {rec.timestampUtc}
                </span>
                <button
                  onClick={() => onGenerateReport(rec)}
                  className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 px-4 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-cyan-500/15 transition cursor-pointer"
                >
                  <FileText className="h-4 w-4" />
                  Generate 1930 Cybercrime Complaint Report
                </button>
              </div>
            </div>

            {/* Full SHA-256 Hash Row with Copy */}
            <div className="rounded-xl border border-emerald-500/25 bg-slate-950/85 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-emerald-400">
                  <FileLock2 className="h-3.5 w-3.5" />
                  SHA-256 Cryptographic Integrity Hash
                </div>
                <div className="mt-1 font-mono text-xs text-emerald-200 break-all select-all">
                  {rec.sha256Hash}
                </div>
              </div>
              <button
                onClick={() => handleCopyHash(rec.id, rec.sha256Hash)}
                className="inline-flex items-center gap-1.5 self-start sm:self-center rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-200 transition shrink-0 cursor-pointer"
              >
                {copiedId === rec.id ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    <span className="text-emerald-300">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    <span>Copy Hash</span>
                  </>
                )}
              </button>
            </div>
          </div>
        ))}

        {filtered.length === 0 && (
          <div className="kavach-card rounded-2xl p-12 text-center text-sm text-slate-400">
            No matching sealed incidents found in the Evidence Vault.
          </div>
        )}
      </div>
    </div>
  );
};
