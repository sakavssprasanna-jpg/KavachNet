import React, { useState } from 'react';
import {
  Activity,
  AlertOctagon,
  LayoutDashboard,
  LifeBuoy,
  Menu,
  ScanSearch,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react';
import type { NavView } from '../types/kavach';

interface LayoutShellProps {
  activeView: NavView;
  onSelectView: (view: NavView) => void;
  onOpenEmergencySos: () => void;
  children: React.ReactNode;
}

const NAV_ITEMS: Array<{
  id: NavView;
  label: string;
  sublabel: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: 'dashboard',
    label: 'Protection Dashboard',
    sublabel: 'Safety Telemetry & Shields',
    icon: LayoutDashboard,
  },
  {
    id: 'scanner',
    label: 'Multi-Modal Threat Scanner',
    sublabel: 'NLP • Voice • Visual & QR • Fusion',
    icon: ScanSearch,
  },
  {
    id: 'assistant',
    label: 'Incident & Recovery Assistant',
    sublabel: 'Triage • Vault • 1930 Recovery',
    icon: LifeBuoy,
  },
  {
    id: 'contacts',
    label: 'Family & Trusted Contacts',
    sublabel: 'Automated SOS Guardians',
    icon: Users,
  },
];

export const LayoutShell: React.FC<LayoutShellProps> = ({
  activeView,
  onSelectView,
  onOpenEmergencySos,
  children,
}) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const renderSidebarContent = () => (
    <div className="flex h-full flex-col justify-between">
      <div>
        {/* Brand Header */}
        <div className="flex items-center gap-3 px-4 py-5 border-b border-sky-400/15">
          <div className="relative flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500/25 to-emerald-500/20 border border-cyan-400/40 text-cyan-300 shadow-lg shadow-cyan-500/10">
            <ShieldCheck className="h-5 w-5" />
            <span className="absolute -top-1 -right-1 flex h-2.5 w-2.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
              <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-emerald-400" />
            </span>
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <span className="font-display text-lg font-extrabold tracking-tight text-white">
                Kavach<span className="text-cyan-400">Net</span>
              </span>
              <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300 border border-cyan-500/30">
                IN
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              AI Cyber Defense &amp; 1930
            </p>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="mt-4 px-3 space-y-1.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;

            return (
              <button
                key={item.id}
                onClick={() => {
                  onSelectView(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center gap-3 rounded-xl px-3 py-2.5 text-left transition-all ${
                  active
                    ? 'bg-cyan-500/15 text-white border border-cyan-400/35 shadow-sm shadow-cyan-500/10'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent'
                }`}
              >
                <div
                  className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${
                    active
                      ? 'bg-cyan-500/20 text-cyan-300'
                      : 'bg-slate-900/80 text-slate-400'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                </div>
                <div className="min-w-0 flex-1">
                  <span className="block truncate text-xs font-semibold">
                    {item.label}
                  </span>
                  <p className="truncate text-[10px] text-slate-400">
                    {item.sublabel}
                  </p>
                </div>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Bottom Engine Heartbeat */}
      <div className="p-4 border-t border-sky-400/15 space-y-3">
        <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3">
          <div className="flex items-center justify-between text-[11px]">
            <span className="flex items-center gap-1.5 font-semibold text-emerald-400">
              <Activity className="h-3.5 w-3.5" />
              4 AI Shields Online
            </span>
            <span className="font-mono text-[10px] text-emerald-300/80">
              v1.0
            </span>
          </div>
          <p className="mt-1 text-[10px] text-slate-400 leading-relaxed">
            NLP • Voice Guard • Visual &amp; QR • Recovery Assistant calibrated for
            Indian scam vectors.
          </p>
        </div>

        <button
          onClick={onOpenEmergencySos}
          className="w-full flex items-center justify-center gap-2 rounded-xl bg-red-600/90 hover:bg-red-500 px-3 py-2.5 text-xs font-bold text-white shadow-lg shadow-red-900/30 transition"
        >
          <AlertOctagon className="h-4 w-4" />
          Emergency 1930 SOS
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#060B19] text-slate-100 kavach-grid-bg">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-72 lg:flex-col lg:fixed lg:inset-y-0 border-r border-sky-400/15 bg-[#070D1E]/95 backdrop-blur-xl z-30">
        {renderSidebarContent()}
      </aside>

      {/* Mobile Sidebar Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative w-72 max-w-[85vw] bg-[#070D1E] border-r border-sky-400/20 h-full z-10">
            <button
              onClick={() => setMobileMenuOpen(false)}
              className="absolute top-4 right-3 rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              aria-label="Close navigation"
            >
              <X className="h-5 w-5" />
            </button>
            {renderSidebarContent()}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-72 flex flex-col min-w-0">
        {/* Sticky Top Status Bar */}
        <header className="sticky top-0 z-20 border-b border-sky-400/15 bg-[#060B19]/85 backdrop-blur-xl">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <button
                onClick={() => setMobileMenuOpen(true)}
                className="lg:hidden rounded-lg border border-slate-700 bg-slate-900 p-2 text-slate-300 hover:text-white"
                aria-label="Open menu"
              >
                <Menu className="h-5 w-5" />
              </button>

              <div className="flex items-center gap-2.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 min-w-0">
                <span className="h-2 w-2 rounded-full bg-emerald-400 shrink-0 animate-pulse" />
                <span className="truncate text-xs font-medium text-emerald-200">
                  KavachNet Shield Active{' '}
                  <span className="hidden sm:inline text-emerald-400/80">
                    • Multi-Modal AI Engine Ready
                  </span>
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              <div className="hidden md:flex items-center gap-2 rounded-lg border border-sky-400/15 bg-slate-900/70 px-3 py-1.5 text-[11px] text-slate-300">
                <span className="text-slate-400">Helpline:</span>
                <span className="font-mono font-semibold text-cyan-300">
                  I4C 1930
                </span>
              </div>

              <button
                onClick={onOpenEmergencySos}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 px-3.5 py-2 text-xs font-bold text-white shadow-lg shadow-red-900/40 border border-red-400/30 transition cursor-pointer"
              >
                <AlertOctagon className="h-4 w-4 animate-pulse" />
                <span>Emergency 1930 SOS</span>
              </button>
            </div>
          </div>
        </header>

        {/* Active View Content */}
        <main className="flex-1 mx-auto w-full max-w-7xl px-4 sm:px-6 lg:px-8 py-6">
          {children}
        </main>
      </div>
    </div>
  );
};
