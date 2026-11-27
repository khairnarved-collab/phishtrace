import { useNavigate } from "react-router-dom";
import { Globe, Link2, Mail, ShieldAlert, Trash2 } from "lucide-react";
import { RiskBadge, TYPE_LABELS, formatTime } from "./ui.jsx";

const ICONS = { url: Link2, email: Mail, website: Globe };

// Table of past investigations. Click a row to open its report.
export default function InvestigationTable({ items, onDelete }) {
  const navigate = useNavigate();
  if (!items.length) {
    return <p className="p-6 text-center text-sm text-slate-400">No investigations yet. Start one above.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="border-b border-ink-700 text-xs uppercase tracking-wide text-slate-500">
          <tr>
            <th className="px-4 py-3 font-medium">Type</th>
            <th className="px-4 py-3 font-medium">Investigated</th>
            <th className="px-4 py-3 font-medium">Score</th>
            <th className="px-4 py-3 font-medium">Risk</th>
            <th className="px-4 py-3 font-medium">Date</th>
            {onDelete && <th className="px-4 py-3" />}
          </tr>
        </thead>
        <tbody>
          {items.map((it) => {
            const Icon = ICONS[it.type];
            return (
              <tr
                key={it.id}
                onClick={() => navigate(`/report/${it.id}`)}
                className="cursor-pointer border-b border-ink-800 last:border-0 hover:bg-ink-850"
              >
                <td className="px-4 py-3">
                  <span className="inline-flex items-center gap-2 text-slate-300">
                    <Icon size={15} className="text-blue-400" /> {TYPE_LABELS[it.type]}
                  </span>
                </td>
                <td className="max-w-xs truncate px-4 py-3 font-mono text-xs text-slate-300 sm:max-w-md" title={it.target}>
                  {it.confirmed_threat && <ShieldAlert size={14} className="mr-1.5 inline text-red-400" />}
                  {it.target}
                </td>
                <td className="px-4 py-3 font-semibold text-white">{it.risk_score}</td>
                <td className="px-4 py-3"><RiskBadge level={it.risk_level} /></td>
                <td className="whitespace-nowrap px-4 py-3 text-slate-400">{formatTime(it.timestamp)}</td>
                {onDelete && (
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={(e) => { e.stopPropagation(); onDelete(it); }}
                      className="rounded p-1.5 text-slate-500 hover:bg-red-500/10 hover:text-red-400"
                      title="Delete from history"
                      aria-label="Delete from history"
                    >
                      <Trash2 size={15} />
                    </button>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
