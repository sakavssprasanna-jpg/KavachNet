import React from 'react';
import {
  ArrowRight,
  BrainCircuit,
  Camera,
  CheckCircle2,
  Cpu,
  FileLock2,
  Link2,
  MessageSquareWarning,
  Mic,
  ScanSearch,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { RadialGauge } from '../components/RadialGauge';
import { SeverityBadge } from '../components/SeverityBadge';
import type {
  EvidenceRecord,
  ScannerTab,
  ShieldEngine,
} from '../types/kavach';

interface DashboardViewProps {
  safetyScore: number;
  engines: ShieldEngine[];
  recentEvidence: EvidenceRecord[];
  onOpenAssistant: () => void;
  onLaunchScanner: (tab: ScannerTab) => void;
  onInspectRecord: (record: EvidenceRecord) => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  safetyScore,
  engines,
  recentEvidence,
  onOpenAssistant,
  onLaunchScanner,
  onInspectRecord,
}) => {
  const featureOverviewCards: Array<{
    title: string;
    whatItChecks: string;
    statusBadge: string;
    statusStyle: string;
    ctaLabel: string;
    icon: React.ComponentType<{ className?: string }>;
    accent: string;
    action: () => void;
  }> = [
    {
      title: 'NLP & URL Shield',
      whatItChecks:
        'Checks SMS, WhatsApp forwards, internship offers, and embedded links for urgency traps and learned scam signals.',
      statusBadge: 'Active • Tab A',
      statusStyle: 'border-cyan-400/35 bg-cyan-500/10 text-cyan-300',
      ctaLabel: 'Open NLP & URL Shield',
      icon: Link2,
      accent: 'from-cyan-500/20 to-sky-500/5 border-cyan-400/30 text-cyan-300',
      action: () => onLaunchScanner('nlp'),
    },
    {
      title: 'Voice Guard',
      whatItChecks:
        'Transcribes English and Teluglish .mp4/audio calls, scores Fake vs. Real likelihood, and surfaces why-fake checks.',
      statusBadge: 'Active • Tab B',
      statusStyle: 'border-rose-400/35 bg-rose-500/10 text-rose-300',
      ctaLabel: 'Open Voice Guard',
      icon: Mic,
      accent: 'from-rose-500/20 to-red-500/5 border-rose-400/30 text-rose-300',
      action: () => onLaunchScanner('voice'),
    },
    {
      title: 'Visual & QR Shield',
      whatItChecks:
        'Decodes UPI/URL QR codes, reads screenshot post text, and checks claimed company domains against official portals.',
      statusBadge: 'Active • Tab C',
      statusStyle: 'border-amber-400/35 bg-amber-500/10 text-amber-300',
      ctaLabel: 'Open Visual & QR Shield',
      icon: Camera,
      accent: 'from-amber-500/20 to-orange-500/5 border-amber-400/30 text-amber-300',
      action: () => onLaunchScanner('vision'),
    },
    {
      title: 'Incident & Recovery Assistant',
      whatItChecks:
        'Builds an incident timeline, extracts IOCs, guides Golden-Hour 1930 containment, hashes evidence, and drafts complaints.',
      statusBadge: 'Active • Feature #4',
      statusStyle: 'border-emerald-400/40 bg-emerald-500/15 text-emerald-300',
      ctaLabel: 'Open Recovery Assistant',
      icon: MessageSquareWarning,
      accent:
        'from-emerald-500/20 to-teal-500/5 border-emerald-400/30 text-emerald-300',
      action: () => onOpenAssistant(),
    },
  ];

  const engineIcons: Record<string, React.ReactNode> = {
    nlp: <BrainCircuit className="h-4 w-4 text-cyan-400" />,
    voice: <Mic className="h-4 w-4 text-rose-400" />,
    vision: <Camera className="h-4 w-4 text-amber-400" />,
    url: <Link2 className="h-4 w-4 text-emerald-400" />,
  };

  return (
    <div className="space-y-6">
      {/* Clean Header & Grounded Motivational Line */}
      <div className="kavach-card rounded-2xl border-cyan-500/20 px-5 py-5 sm:px-6 flex flex-col md:flex-row md:items-center md:justify-between gap-4 relative overflow-hidden">
        <div className="absolute -left-12 -top-12 h-40 w-40 rounded-full bg-cyan-500/10 blur-3xl pointer-events-none" />
        <div className="relative space-y-1.5">
          <div className="inline-flex items-center gap-1.5 rounded-full border border-cyan-400/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
            <ShieldCheck className="h-3 w-3" />
            <span>KavachNet Protection Dashboard</span>
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-white">
            Multi-Modal Digital Protection Center
          </h1>
          <p className="text-sm font-medium text-slate-200 max-w-2xl">
            Verify before you click, reply, or pay—clear signals across links, calls, and visuals.
          </p>
        </div>

        <button
          onClick={() => onLaunchScanner('nlp')}
          className="relative inline-flex items-center gap-2 self-start md:self-center rounded-xl bg-cyan-500 hover:bg-cyan-400 px-4 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-cyan-500/20 transition cursor-pointer shrink-0"
        >
          <ScanSearch className="h-4 w-4" />
          Launch Threat Scanner
        </button>
      </div>

      {/* Structured Feature Overview Cards ("What Each Does") */}
      <section className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-300">
            Protection Modules • What Each Does
          </h2>
          <span className="font-mono text-[11px] text-slate-400 hidden sm:inline">
            Select a module to inspect links, calls, visuals, or recovery support
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {featureOverviewCards.map((card) => {
            const Icon = card.icon;
            return (
              <button
                key={card.title}
                type="button"
                onClick={card.action}
                className="kavach-card kavach-card-hover rounded-2xl p-4 sm:p-5 text-left flex flex-col justify-between gap-4 cursor-pointer"
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div
                      className={`flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br border ${card.accent} shrink-0`}
                    >
                      <Icon className="h-5 w-5" />
                    </div>
                    <span
                      className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${card.statusStyle}`}
                    >
                      {card.statusBadge}
                    </span>
                  </div>

                  <div>
                    <h3 className="text-sm font-bold text-white">
                      {card.title}
                    </h3>
                    <p className="mt-1.5 text-xs text-slate-300 leading-relaxed">
                      {card.whatItChecks}
                    </p>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs font-semibold text-cyan-400">
                  <span>{card.ctaLabel}</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Hero Status Card */}
      <section className="kavach-card rounded-2xl p-6 relative overflow-hidden">
        <div className="absolute -right-16 -top-16 h-56 w-56 rounded-full bg-emerald-500/10 blur-3xl pointer-events-none" />
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
          {/* Left Gauge */}
          <div className="lg:col-span-4 flex flex-col items-center justify-center text-center border-b lg:border-b-0 lg:border-r border-sky-400/15 pb-6 lg:pb-0 lg:pr-6">
            <RadialGauge
              value={safetyScore}
              label="Protected"
              sublabel="Overall Safety Score"
              mode="safety"
              size={196}
            />
            <div className="mt-3 inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>Zero Unmitigated Breaches</span>
            </div>
          </div>

          {/* Right Active AI Shields Grid */}
          <div className="lg:col-span-8 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold uppercase tracking-wider text-cyan-300 flex items-center gap-2">
                  <Cpu className="h-4 w-4" />
                  Active Multi-Modal AI Shields
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Synchronized edge + FastAPI inference pipelines protecting
                  SMS, Voice, UPI &amp; Web channels.
                </p>
              </div>
              <span className="font-mono text-[11px] rounded-lg border border-slate-700 bg-slate-900/80 px-2.5 py-1 text-slate-300">
                543 telemetry checks today
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {engines.map((engine) => (
                <div
                  key={engine.id}
                  className="rounded-xl border border-sky-400/15 bg-slate-900/70 p-3.5 hover:border-cyan-400/35 transition"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-800 border border-slate-700">
                        {engineIcons[engine.id]}
                      </div>
                      <div>
                        <h3 className="text-xs font-bold text-white">
                          {engine.name}
                        </h3>
                        <p className="text-[11px] text-slate-400">
                          {engine.subtitle}
                        </p>
                      </div>
                    </div>
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-300 border border-emerald-500/30">
                      <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                      {engine.status}
                    </span>
                  </div>
                  <div className="mt-3 flex items-center justify-between border-t border-slate-800/90 pt-2 text-[11px] font-mono text-slate-400">
                    <span>Acc: {engine.accuracy}</span>
                    <span>Latency: {engine.latencyMs}ms</span>
                    <span>{engine.scansToday} scans</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Scam Lifecycle Strip */}
      <section className="kavach-card rounded-2xl p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-bold text-white uppercase tracking-wider">
              End-to-End Scam Defense Lifecycle
            </h2>
          </div>
          <span className="text-xs text-slate-400 hidden sm:inline">
            Click any stage to jump directly to its defense module
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-stretch">
          <button
            onClick={() => onLaunchScanner('nlp')}
            className="text-left rounded-xl border border-emerald-500/30 bg-emerald-500/5 hover:bg-emerald-500/10 p-4 transition group cursor-pointer"
          >
            <div className="flex items-center justify-between">
              <span className="font-mono text-[11px] font-bold text-emerald-400 uppercase">
                Stage 1 • BEFORE: Prevent
              </span>
              <ArrowRight className="h-4 w-4 text-emerald-400 group-hover:translate-x-0.5 transition" />
            </div>
            <h3 className="mt-1.5 text-sm font-bold text-white">
              Proactive Link, SMS &amp; QR Screening
            </h3>
            <p className="mt-1 text-xs text-slate-300 leading-relaxed">
              Block malicious SBI/KYC domains, UPI QR debit traps &amp; fake
              hiring screenshots before money leaves your account.
            </p>
          </button>

          <button
            onClick={() => onOpenAssistant()}
            className="text-left rounded-xl border border-cyan-500/30 bg-cyan-500/5 hover:bg-cyan-500/10 p-4 transition group cursor-pointer"
          >
            <div className="flex items-center justify-between">
              <span className="font-mono text-[11px] font-bold text-cyan-400 uppercase">
                Stage 2 • DURING: Detect &amp; Intervene
              </span>
              <ArrowRight className="h-4 w-4 text-cyan-400 group-hover:translate-x-0.5 transition" />
            </div>
            <h3 className="mt-1.5 text-sm font-bold text-white">
              Incident Assistant &amp; Family SOS Interrupt
            </h3>
            <p className="mt-1 text-xs text-slate-300 leading-relaxed">
              Break Digital Arrest fear isolation in English or తెలుగు and alert
              trusted family contacts in one click.
            </p>
          </button>

          <button
            onClick={() => onOpenAssistant()}
            className="text-left rounded-xl border border-amber-500/30 bg-amber-500/5 hover:bg-amber-500/10 p-4 transition group cursor-pointer"
          >
            <div className="flex items-center justify-between">
              <span className="font-mono text-[11px] font-bold text-amber-400 uppercase">
                Stage 3 • AFTER: SHA-256 &amp; 1930 Recovery
              </span>
              <ArrowRight className="h-4 w-4 text-amber-400 group-hover:translate-x-0.5 transition" />
            </div>
            <h3 className="mt-1.5 text-sm font-bold text-white">
              Tamper-Proof Vault &amp; NCRP Dossier
            </h3>
            <p className="mt-1 text-xs text-slate-300 leading-relaxed">
              Seal forensic timelines with SHA-256 digests and export ready-to-file
              1930 / cybercrime.gov.in complaint PDFs.
            </p>
          </button>
        </div>
      </section>



      {/* Recent Security Activity Feed */}
      <section className="kavach-card rounded-2xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-sky-400/15">
          <div className="flex items-center gap-2.5">
            <FileLock2 className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-bold text-white">
              Recent Security Activity &amp; Sealed SHA-256 Telemetry
            </h2>
          </div>
          <button
            onClick={() => onOpenAssistant()}
            className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
          >
            Open Recovery Assistant <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="divide-y divide-slate-800/80">
          {recentEvidence.slice(0, 4).map((item) => (
            <div
              key={item.id}
              className="px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3 hover:bg-slate-900/50 transition"
            >
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge verdict={item.verdict} />
                  <span className="font-mono text-xs font-semibold text-cyan-300">
                    {item.id}
                  </span>
                  <span className="text-xs text-slate-400">
                    • {item.sourceModality}
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">
                    • {item.timestampUtc}
                  </span>
                </div>
                <h3 className="text-sm font-semibold text-white">
                  {item.threatCategory}
                </h3>
                <p className="text-xs text-slate-400 line-clamp-1">
                  {item.summary}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-3 shrink-0">
                <div className="rounded-lg border border-slate-800 bg-slate-950/80 px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500 uppercase">
                    SHA-256 Preview
                  </div>
                  <div className="font-mono text-[11px] text-emerald-300">
                    {item.sha256Hash.slice(0, 16)}...{item.sha256Hash.slice(-6)}
                  </div>
                </div>

                {item.reportedTo1930 && (
                  <span className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/10 border border-emerald-500/30 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    1930 Filed
                  </span>
                )}

                <button
                  onClick={() => onInspectRecord(item)}
                  className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-1.5 text-xs font-semibold text-cyan-300 transition cursor-pointer"
                >
                  1930 Report
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
