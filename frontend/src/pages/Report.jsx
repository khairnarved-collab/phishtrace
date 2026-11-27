import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Download, Info, ListChecks, ShieldAlert, ShieldQuestion, Lightbulb } from "lucide-react";
import { api } from "../api.js";
import {
  ErrorBox, LEVEL_STYLES, RiskBadge, ScoreGauge, SeverityBadge, Spinner, StatusPill, TYPE_LABELS, formatTime,
} from "../components/ui.jsx";

function FindingCard({ f }) {
  const intel = f.kind === "threat_intel";
  const border = intel ? "border-l-red-500" : {
    critical: "border-l-red-500", high: "border-l-orange-500", medium: "border-l-yellow-500", low: "border-l-green-500",
  }[f.severity];
  return (
    <div className={`rounded-lg border border-ink-700 border-l-4 ${border} bg-ink-850 p-4`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-semibold text-white">{f.title}</h4>
        <div className="flex items-center gap-2">
          {intel ? (
            <span className="rounded-md bg-red-600 px-2 py-0.5 text-xs font-bold text-white">CONFIRMED</span>
          ) : (
            <>
              <SeverityBadge severity={f.severity} />
              <span className="text-xs text-slate-500">+{f.points} pts</span>
            </>
          )}
        </div>
      </div>
      <p className="mt-2 text-sm leading-relaxed text-slate-300">{f.explanation}</p>
      {f.evidence && (
        <p className="mt-2 break-all rounded bg-ink-950 px-2 py-1 font-mono text-xs text-slate-400">Evidence: {f.evidence}</p>
      )}
    </div>
  );
}

export default function Report() {
  const { id } = useParams();
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    setReport(null);
    api.getInvestigation(id).then(setReport).catch((e) => setError(e.message));
  }, [id]);

  if (error) return <div className="mx-auto max-w-3xl pt-6"><ErrorBox message={error} /></div>;
  if (!report) return <div className="pt-10"><Spinner text="Loading report…" /></div>;

  const s = LEVEL_STYLES[report.risk_level];
  const intel = report.findings.filter((f) => f.kind === "threat_intel");
  const indicators = report.findings.filter((f) => f.kind !== "threat_intel");
  const newLink = `/investigate/${report.type}`;

  return (
    <div className="space-y-6 pt-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link to="/history" className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-white">
          <ArrowLeft size={16} /> Back to history
        </Link>
        <div className="flex gap-2">
          <Link to={newLink} className="btn-ghost">New {TYPE_LABELS[report.type]} investigation</Link>
          <a href={api.pdfUrl(report.id)} className="btn-primary" download>
            <Download size={16} /> Download PDF
          </a>
        </div>
      </div>

      {/* Summary */}
      <section className={`card flex flex-col gap-6 border-2 p-6 md:flex-row md:items-center ${s.border}`}>
        <div className="flex shrink-0 justify-center"><ScoreGauge score={report.risk_score} level={report.risk_level} /></div>
        <div className="min-w-0 flex-1 space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`text-2xl font-bold ${s.text}`}>{report.risk_level} Risk</span>
            {report.confirmed_threat && (
              <span className="inline-flex items-center gap-1 rounded-md bg-red-600 px-2 py-0.5 text-xs font-bold text-white">
                <ShieldAlert size={13} /> Threat intel match
              </span>
            )}
          </div>
          <p className="text-slate-300">{report.summary}</p>
          <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[auto_1fr]">
            <dt className="text-slate-500">Investigated {TYPE_LABELS[report.type]}</dt>
            <dd className="break-all font-mono text-xs text-slate-200 sm:text-sm">{report.target}</dd>
            <dt className="text-slate-500">Timestamp</dt>
            <dd className="text-slate-300">{formatTime(report.timestamp)}</dd>
            <dt className="text-slate-500">Report ID</dt>
            <dd className="text-slate-300">#{report.id}</dd>
          </dl>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          {intel.length > 0 && (
            <section className="card space-y-3 border-red-500/50 p-5">
              <h3 className="flex items-center gap-2 font-semibold text-red-300">
                <ShieldAlert size={18} /> Confirmed threat intelligence matches
              </h3>
              {intel.map((f, i) => <FindingCard key={i} f={f} />)}
            </section>
          )}

          <section className="card space-y-3 p-5">
            <h3 className="flex items-center gap-2 font-semibold text-white">
              <ShieldQuestion size={18} className="text-yellow-400" /> Suspicious indicators ({indicators.length})
            </h3>
            <p className="text-xs text-slate-500">Warning signs found by transparent rules. They are not proof on their own.</p>
            {indicators.length === 0 ? (
              <p className="rounded-lg bg-ink-850 p-4 text-sm text-slate-300">
                No suspicious indicators were found. This does <b>not</b> guarantee it is safe.
              </p>
            ) : (
              indicators.map((f, i) => <FindingCard key={i} f={f} />)
            )}
          </section>

          <section className="card p-5">
            <h3 className="mb-3 flex items-center gap-2 font-semibold text-white">
              <ListChecks size={18} className="text-blue-400" /> Detection results ({report.checks.length} checks)
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <tbody>
                  {report.checks.map((c, i) => (
                    <tr key={i} className="border-b border-ink-800 last:border-0 align-top">
                      <td className="py-2.5 pr-4 font-medium text-slate-200">{c.name}</td>
                      <td className="whitespace-nowrap py-2.5 pr-4"><StatusPill status={c.status} /></td>
                      <td className="break-all py-2.5 text-slate-400">{c.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>

        <aside className="space-y-6">
          <section className="card p-5">
            <h3 className="mb-3 flex items-center gap-2 font-semibold text-white">
              <Lightbulb size={18} className="text-blue-400" /> Recommended actions
            </h3>
            <ul className="space-y-2.5 text-sm text-slate-300">
              {report.recommendations.map((r) => (
                <li key={r} className="flex gap-2"><span className="text-blue-400">›</span>{r}</li>
              ))}
            </ul>
          </section>

          {report.notes.length > 0 && (
            <section className="card p-5">
              <h3 className="mb-3 flex items-center gap-2 font-semibold text-white">
                <Info size={18} className="text-slate-400" /> Notes & limitations
              </h3>
              <ul className="space-y-2.5 text-sm text-slate-400">
                {report.notes.map((n) => <li key={n}>{n}</li>)}
              </ul>
            </section>
          )}

          <section className="card p-5 text-xs leading-relaxed text-slate-500">
            <p className="mb-2 font-semibold text-slate-400">Score legend</p>
            <div className="space-y-1.5">
              <div className="flex justify-between"><RiskBadge level="Low" /> <span>0 – 24</span></div>
              <div className="flex justify-between"><RiskBadge level="Medium" /> <span>25 – 49</span></div>
              <div className="flex justify-between"><RiskBadge level="High" /> <span>50 – 74</span></div>
              <div className="flex justify-between"><RiskBadge level="Critical" /> <span>75 – 100</span></div>
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
