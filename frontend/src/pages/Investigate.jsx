// One page component used for all three investigation types.
// The `type` prop decides which form and API call is used.
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Globe, Link2, Mail, Search, ShieldCheck } from "lucide-react";
import { api } from "../api.js";
import { ErrorBox, Spinner } from "../components/ui.jsx";
import { SAMPLE_EMAILS, SAMPLE_URLS, SAMPLE_WEBSITES } from "../samples.js";

const CONFIG = {
  url: {
    icon: Link2,
    title: "URL Investigation",
    intro: "Paste a link. PhishTrace analyses the address as text — it is never opened.",
    checks: ["HTTPS usage", "Suspicious characters (@, punycode, unicode)", "Misleading words & brand look-alikes",
             "IP address instead of domain", "Long or suspicious parameters", "Domain age (WHOIS)", "Threat intelligence"],
    steps: ["Parsing URL…", "Checking domain structure…", "Looking up domain age…", "Querying threat intelligence…"],
    samples: SAMPLE_URLS,
  },
  website: {
    icon: Globe,
    title: "Website Investigation",
    intro: "Enter a website address. PhishTrace safely reads only its HTML — no scripts run, no forms are submitted.",
    checks: ["Login & password forms", "Personal / card data collection", "Misleading page title",
             "Server and script redirects", "Unusual page structure", "Brand impersonation", "TLS certificate"],
    steps: ["Validating address (SSRF protection)…", "Fetching page HTML safely…", "Inspecting forms and structure…", "Querying threat intelligence…"],
    samples: SAMPLE_WEBSITES,
  },
  email: {
    icon: Mail,
    title: "Email Investigation",
    intro: "Paste the email text (headers optional). Links are analysed, never clicked.",
    checks: ["Urgent or threatening language", "Password / OTP requests", "Banking & payment requests",
             "Fake offers and rewards", "Sender impersonation & Reply-To tricks", "Suspicious links"],
    steps: ["Reading email content…", "Analysing language patterns…", "Checking sender details…", "Analysing links…"],
  },
};

export default function Investigate({ type }) {
  const cfg = CONFIG[type];
  const Icon = cfg.icon;
  const navigate = useNavigate();
  const [url, setUrl] = useState("");
  const [content, setContent] = useState("");
  const [sender, setSender] = useState("");
  const [loading, setLoading] = useState(false);
  const [step, setStep] = useState(0);
  const [error, setError] = useState("");

  // reset the form when switching between URL / Website / Email pages
  useEffect(() => { setUrl(""); setContent(""); setSender(""); setError(""); }, [type]);

  // cycle the loading message so the user sees progress
  useEffect(() => {
    if (!loading) return;
    setStep(0);
    const t = setInterval(() => setStep((s) => Math.min(s + 1, cfg.steps.length - 1)), 1400);
    return () => clearInterval(t);
  }, [loading, cfg.steps.length]);

  async function submit(e) {
    e.preventDefault();
    setError("");
    if (type === "email" ? !content.trim() : !url.trim()) {
      setError(type === "email" ? "Please paste the email content first." : "Please enter a URL first.");
      return;
    }
    setLoading(true);
    try {
      const report =
        type === "url" ? await api.investigateUrl(url)
        : type === "website" ? await api.investigateWebsite(url)
        : await api.investigateEmail(content, sender);
      navigate(`/report/${report.id}`);
    } catch (err) {
      setError(err.message);
      setLoading(false);
    }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-6 pt-4">
      <div className="flex items-center gap-3">
        <span className="grid h-11 w-11 place-items-center rounded-lg bg-blue-500/10 text-blue-400"><Icon size={22} /></span>
        <div>
          <h1 className="text-2xl font-bold text-white">{cfg.title}</h1>
          <p className="text-sm text-slate-400">{cfg.intro}</p>
        </div>
      </div>

      <form onSubmit={submit} className="card space-y-4 p-6">
        {type === "email" ? (
          <>
            <div>
              <label htmlFor="sender" className="mb-1.5 block text-sm font-medium text-slate-300">
                Sender address <span className="text-slate-500">(optional)</span>
              </label>
              <input id="sender" className="input-field" placeholder='e.g. "PayPal" <service@paypa1-support.com>'
                     value={sender} onChange={(e) => setSender(e.target.value)} disabled={loading} />
            </div>
            <div>
              <label htmlFor="content" className="mb-1.5 block text-sm font-medium text-slate-300">Email content</label>
              <textarea id="content" rows={12} className="input-field font-mono text-sm"
                        placeholder="Paste the full email here, including From:/Subject: lines if you have them…"
                        value={content} onChange={(e) => setContent(e.target.value)} disabled={loading} />
              <p className="mt-1 text-right text-xs text-slate-500">{content.length.toLocaleString()} / 50,000</p>
            </div>
          </>
        ) : (
          <div>
            <label htmlFor="url" className="mb-1.5 block text-sm font-medium text-slate-300">
              {type === "url" ? "URL to investigate" : "Website address"}
            </label>
            <input id="url" className="input-field font-mono text-sm" placeholder="https://example.com/login"
                   value={url} onChange={(e) => setUrl(e.target.value)} disabled={loading} autoComplete="off" />
          </div>
        )}

        <ErrorBox message={error} />

        <div className="flex flex-wrap items-center justify-between gap-4">
          {loading ? <Spinner text={cfg.steps[step]} /> : <span className="text-xs text-slate-500">Results are saved to your history.</span>}
          <button type="submit" className="btn-primary" disabled={loading}>
            <Search size={16} /> {loading ? "Investigating…" : "Investigate"}
          </button>
        </div>
      </form>

      {/* Samples */}
      <div className="card p-5">
        <h2 className="mb-3 text-sm font-semibold text-white">Try a sample</h2>
        <div className="flex flex-wrap gap-2">
          {type === "email"
            ? SAMPLE_EMAILS.map((s) => (
                <button key={s.label} type="button" className="btn-ghost py-1.5 text-xs" disabled={loading}
                        onClick={() => { setContent(s.content); setSender(""); setError(""); }}>
                  {s.label}
                </button>
              ))
            : cfg.samples.map((s) => (
                <button key={s.value} type="button" className="btn-ghost py-1.5 text-xs" disabled={loading}
                        onClick={() => { setUrl(s.value); setError(""); }} title={s.value}>
                  {s.label}
                </button>
              ))}
        </div>
        <p className="mt-3 text-xs text-slate-500">Samples are made-up examples for demonstration.</p>
      </div>

      <div className="card p-5">
        <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
          <ShieldCheck size={16} className="text-blue-400" /> What this investigation checks
        </h2>
        <ul className="grid gap-x-6 gap-y-1.5 text-sm text-slate-400 sm:grid-cols-2">
          {cfg.checks.map((c) => <li key={c} className="before:mr-2 before:text-blue-400 before:content-['›']">{c}</li>)}
        </ul>
      </div>
    </div>
  );
}
