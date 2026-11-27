import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, Globe, Link2, Mail, ShieldAlert, ShieldCheck, Activity, AlertTriangle } from "lucide-react";
import { api } from "../api.js";
import InvestigationTable from "../components/InvestigationTable.jsx";
import { ErrorBox, Spinner } from "../components/ui.jsx";

const CARDS = [
  {
    to: "/investigate/url", icon: Link2, title: "Investigate URL",
    text: "Check a link for HTTPS, IP hosts, look-alike domains, misleading words, risky parameters and domain age.",
  },
  {
    to: "/investigate/email", icon: Mail, title: "Investigate Email",
    text: "Paste an email to detect urgency, threats, credential requests, fake rewards, impersonation and bad links.",
  },
  {
    to: "/investigate/website", icon: Globe, title: "Investigate Website",
    text: "Safely read a page's HTML to find fake login forms, data collection, misleading titles and redirects.",
  },
];

function Stat({ icon: Icon, label, value, tone }) {
  return (
    <div className="card p-5">
      <div className="flex items-center justify-between">
        <span className="text-sm text-slate-400">{label}</span>
        <Icon size={18} className={tone} />
      </div>
      <div className="mt-2 text-3xl font-bold text-white">{value}</div>
    </div>
  );
}

export default function Home() {
  const [stats, setStats] = useState(null);
  const [recent, setRecent] = useState([]);
  const [status, setStatus] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([api.stats(), api.listInvestigations({ limit: 6 }), api.status()])
      .then(([s, r, st]) => { setStats(s); setRecent(r); setStatus(st); })
      .catch((e) => setError(e.message));
  }, []);

  return (
    <div className="space-y-12">
      {/* Hero */}
      <section className="pt-6 text-center sm:pt-10">
        <p className="mb-3 text-xs font-semibold uppercase tracking-[0.2em] text-blue-400">Phishing investigation platform</p>
        <h1 className="text-4xl font-bold tracking-tight text-white sm:text-5xl">Investigate Before You Trust.</h1>
        <p className="mx-auto mt-4 max-w-xl text-slate-400">
          Detect phishing threats, suspicious websites and malicious emails.
        </p>
      </section>

      {/* Investigation cards */}
      <section className="grid gap-4 md:grid-cols-3">
        {CARDS.map(({ to, icon: Icon, title, text }) => (
          <Link key={to} to={to} className="card group flex flex-col p-6 transition hover:border-blue-500/60 hover:bg-ink-850">
            <span className="mb-4 grid h-11 w-11 place-items-center rounded-lg bg-blue-500/10 text-blue-400">
              <Icon size={22} />
            </span>
            <h2 className="text-lg font-semibold text-white">{title}</h2>
            <p className="mt-2 flex-1 text-sm leading-relaxed text-slate-400">{text}</p>
            <span className="mt-5 inline-flex items-center gap-1.5 text-sm font-semibold text-blue-400">
              Start <ArrowRight size={16} className="transition group-hover:translate-x-0.5" />
            </span>
          </Link>
        ))}
      </section>

      {/* Dashboard */}
      <section className="space-y-4">
        <h2 className="text-xl font-semibold text-white">Dashboard</h2>
        <ErrorBox message={error} />
        {!stats && !error && <Spinner text="Loading dashboard…" />}
        {stats && (
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat icon={Activity} label="Total investigations" value={stats.total} tone="text-blue-400" />
            <Stat icon={ShieldAlert} label="High-risk detections" value={stats.high_risk} tone="text-red-400" />
            <Stat icon={AlertTriangle} label="Medium-risk" value={stats.medium_risk} tone="text-yellow-400" />
            <Stat icon={ShieldCheck} label="Low-risk detections" value={stats.low_risk} tone="text-green-400" />
          </div>
        )}

        <div className="card">
          <div className="flex items-center justify-between border-b border-ink-700 px-4 py-3">
            <h3 className="font-semibold text-white">Recent investigations</h3>
            <Link to="/history" className="text-sm font-medium text-blue-400 hover:text-blue-300">View all</Link>
          </div>
          {stats && <InvestigationTable items={recent} />}
        </div>

        {status && (
          <div className="card flex flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3 text-xs text-slate-400">
            <span className="font-semibold text-slate-300">Integrations:</span>
            {[
              ["Google Safe Browsing", status.integrations.google_safe_browsing],
              ["VirusTotal", status.integrations.virustotal],
              ["WHOIS domain age", status.integrations.whois],
            ].map(([name, on]) => (
              <span key={name} className="inline-flex items-center gap-1.5">
                <span className={`h-2 w-2 rounded-full ${on ? "bg-green-400" : "bg-slate-600"}`} />
                {name}: {on ? "enabled" : "not configured"}
              </span>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
