import React, { useState } from 'react';
import {
  Bell,
  BellOff,
  CheckCircle2,
  ExternalLink,
  Globe,
  Mail,
  Phone,
  PhoneCall,
  Plus,
  Send,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserPlus,
} from 'lucide-react';
import type { TrustedContact } from '../types/kavach';

interface ContactsViewProps {
  contacts: TrustedContact[];
  onAddContact: (contact: Omit<TrustedContact, 'id'>) => void;
  onToggleNotify: (id: string) => void;
  onRemoveContact: (id: string) => void;
  onTestAlertAll: () => Promise<void>;
}

export const ContactsView: React.FC<ContactsViewProps> = ({
  contacts,
  onAddContact,
  onToggleNotify,
  onRemoveContact,
  onTestAlertAll,
}) => {
  const [name, setName] = useState('');
  const [relation, setRelation] = useState('Mother');
  const [phone, setPhone] = useState('');
  const [email, setEmail] = useState('');
  const [notifyOnCritical, setNotifyOnCritical] = useState(true);
  const [testingSos, setTestingSos] = useState(false);
  const [testToast, setTestToast] = useState(false);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || (!phone.trim() && !email.trim())) return;
    onAddContact({
      name: name.trim(),
      relation: relation.trim() || 'Family',
      phone: phone.trim() || 'Not provided',
      email: email.trim() || 'Not provided',
      notifyOnCritical,
    });
    setName('');
    setPhone('');
    setEmail('');
  };

  const handleTestBroadcast = async () => {
    setTestingSos(true);
    await onTestAlertAll();
    setTestingSos(false);
    setTestToast(true);
    setTimeout(() => setTestToast(false), 3000);
  };

  const activeCount = contacts.filter((c) => c.notifyOnCritical).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-white">
            Family &amp; Trusted Contacts
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Automated guardians who receive instant SMS &amp; email alerts
            whenever KavachNet detects a CRITICAL SCAM.
          </p>
        </div>

        <button
          onClick={handleTestBroadcast}
          disabled={testingSos || activeCount === 0}
          className="inline-flex items-center gap-2 rounded-xl bg-amber-500 hover:bg-amber-400 disabled:opacity-50 px-4 py-2.5 text-xs font-bold text-slate-950 transition self-start cursor-pointer"
        >
          <Send className="h-4 w-4" />
          {testingSos
            ? 'Dispatching Test SOS...'
            : `Send Test Guardian Alert (${activeCount})`}
        </button>
      </div>

      {testToast && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs font-medium text-emerald-200">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          Test CRITICAL SCAM alert preview dispatched to {activeCount} active
          trusted contacts.
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Add Contact Form */}
        <form
          onSubmit={handleSubmit}
          className="lg:col-span-5 kavach-card rounded-2xl p-5 space-y-4"
        >
          <div className="flex items-center gap-2 text-sm font-bold text-white">
            <UserPlus className="h-4 w-4 text-cyan-400" />
            <span>Add Trusted Family Contact</span>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1">
              Full Name
            </label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g., Lakshmi Narayana"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/80 px-3.5 py-2.5 text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1">
              Relation
            </label>
            <select
              value={relation}
              onChange={(e) => setRelation(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/80 px-3.5 py-2.5 text-xs text-white focus:border-cyan-400 focus:outline-none"
            >
              <option value="Mother">Mother</option>
              <option value="Father">Father</option>
              <option value="Spouse">Spouse</option>
              <option value="Sister">Sister</option>
              <option value="Brother">Brother</option>
              <option value="Son / Daughter">Son / Daughter</option>
              <option value="Trusted Friend">Trusted Friend</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1">
              Mobile Number (+91)
            </label>
            <input
              type="tel"
              value={phone}
              onChange={(e) => setPhone(e.target.value)}
              placeholder="+91 98480 12345"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/80 px-3.5 py-2.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1">
              Email Address
            </label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="guardian@example.in"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/80 px-3.5 py-2.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <label className="flex items-center gap-2.5 rounded-xl border border-slate-800 bg-slate-950/60 p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={notifyOnCritical}
              onChange={(e) => setNotifyOnCritical(e.target.checked)}
              className="accent-cyan-500 h-4 w-4"
            />
            <span className="text-xs text-slate-300">
              Auto-alert immediately on <strong className="text-red-400">CRITICAL SCAM</strong>
            </span>
          </label>

          <button
            type="submit"
            className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 px-4 py-2.5 text-xs font-bold text-slate-950 transition cursor-pointer"
          >
            <Plus className="h-4 w-4" />
            Add Guardian Contact
          </button>
        </form>

        {/* Contact Cards */}
        <div className="lg:col-span-7 space-y-3">
          {contacts.map((c) => (
            <div
              key={c.id}
              className="kavach-card kavach-card-hover rounded-2xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
            >
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-bold text-white">{c.name}</h3>
                  <span className="rounded-full bg-cyan-500/15 border border-cyan-500/30 px-2.5 py-0.5 text-[10px] font-semibold text-cyan-300">
                    {c.relation}
                  </span>
                  {c.notifyOnCritical && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                      <ShieldCheck className="h-3 w-3" />
                      Auto-SOS Active
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300 font-mono">
                  <span className="inline-flex items-center gap-1.5">
                    <Phone className="h-3.5 w-3.5 text-slate-400" />
                    {c.phone}
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <Mail className="h-3.5 w-3.5 text-slate-400" />
                    {c.email}
                  </span>
                </div>

                {c.lastAlertedAt && (
                  <div className="text-[11px] font-mono text-amber-300">
                    Last SOS Dispatched: {c.lastAlertedAt}
                  </div>
                )}
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  onClick={() => onToggleNotify(c.id)}
                  className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-semibold border transition cursor-pointer ${
                    c.notifyOnCritical
                      ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                      : 'border-slate-700 bg-slate-900 text-slate-400 hover:text-white'
                  }`}
                >
                  {c.notifyOnCritical ? (
                    <>
                      <Bell className="h-3.5 w-3.5" />
                      Active
                    </>
                  ) : (
                    <>
                      <BellOff className="h-3.5 w-3.5" />
                      Paused
                    </>
                  )}
                </button>

                <button
                  onClick={() => onRemoveContact(c.id)}
                  className="rounded-xl border border-red-500/25 bg-red-500/10 hover:bg-red-500/20 p-2 text-red-400 transition cursor-pointer"
                  aria-label={`Remove ${c.name}`}
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Official Cyber & Helpline Quick Links */}
      <section className="kavach-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-bold text-white">
              Official Cyber &amp; Helpline Quick Links
            </h2>
          </div>
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Verified Government Channels • India
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
          <a
            href="tel:1930"
            className="group rounded-xl border border-red-500/30 bg-red-500/10 hover:bg-red-500/15 p-4 transition flex flex-col justify-between gap-3"
          >
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-bold text-red-300">
                  <PhoneCall className="h-3.5 w-3.5" />
                  1930 HELPLINE
                </span>
                <span className="rounded-md border border-red-400/30 bg-red-500/20 px-2 py-0.5 font-mono text-[10px] font-semibold text-red-200">
                  Call Now
                </span>
              </div>
              <h3 className="text-xs font-bold text-white group-hover:text-red-200 transition">
                National Cyber Crime Helpline — 1930
              </h3>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                Use immediately during financial or UPI fraud (&lt; 2 hrs) to trigger bank/NPCI freeze and lien marking.
              </p>
            </div>
            <div className="font-mono text-[11px] text-red-300 flex items-center gap-1.5">
              <Phone className="h-3 w-3" />
              tel:1930
            </div>
          </a>

          <a
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noopener noreferrer"
            className="group rounded-xl border border-cyan-500/30 bg-cyan-500/10 hover:bg-cyan-500/15 p-4 transition flex flex-col justify-between gap-3"
          >
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-bold text-cyan-300">
                  <Globe className="h-3.5 w-3.5" />
                  NCRP PORTAL
                </span>
                <ExternalLink className="h-3.5 w-3.5 text-cyan-300 group-hover:translate-x-0.5 transition" />
              </div>
              <h3 className="text-xs font-bold text-white group-hover:text-cyan-200 transition">
                National Cyber Crime Reporting Portal
              </h3>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                File written cybercrime reports with UTRs, SHA-256 evidence hashes, scam links, and impersonation details.
              </p>
            </div>
            <div className="font-mono text-[11px] text-cyan-300 truncate">
              https://cybercrime.gov.in
            </div>
          </a>

          <a
            href="https://sancharsaathi.gov.in"
            target="_blank"
            rel="noopener noreferrer"
            className="group rounded-xl border border-emerald-500/30 bg-emerald-500/10 hover:bg-emerald-500/15 p-4 transition flex flex-col justify-between gap-3"
          >
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-bold text-emerald-300">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  CHAKSHU / DOT
                </span>
                <ExternalLink className="h-3.5 w-3.5 text-emerald-300 group-hover:translate-x-0.5 transition" />
              </div>
              <h3 className="text-xs font-bold text-white group-hover:text-emerald-200 transition">
                Sanchar Saathi / Chakshu Portal
              </h3>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                Report suspicious scam calls, fake KYC SMS, or fraudulent WhatsApp numbers for telecom blocking.
              </p>
            </div>
            <div className="font-mono text-[11px] text-emerald-300 truncate">
              https://sancharsaathi.gov.in
            </div>
          </a>
        </div>
      </section>
    </div>
  );
};
