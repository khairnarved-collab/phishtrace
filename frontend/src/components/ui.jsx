// Small reusable UI pieces used across the app.
import { AlertTriangle, CheckCircle2, CircleSlash, Loader2, MinusCircle, XCircle } from "lucide-react";

// Colours for each risk level (green / yellow / orange / red)
export const LEVEL_STYLES = {
  Low: { text: "text-green-400", bg: "bg-green-500/10", border: "border-green-500/40", stroke: "#22c55e" },
  Medium: { text: "text-yellow-400", bg: "bg-yellow-500/10", border: "border-yellow-500/40", stroke: "#eab308" },
  High: { text: "text-orange-400", bg: "bg-orange-500/10", border: "border-orange-500/40", stroke: "#f97316" },
  Critical: { text: "text-red-400", bg: "bg-red-500/10", border: "border-red-500/50", stroke: "#ef4444" },
};

const SEVERITY_TO_LEVEL = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };

export function RiskBadge({ level, className = "" }) {
  const s = LEVEL_STYLES[level] || LEVEL_STYLES.Low;
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold ${s.text} ${s.bg} ${s.border} ${className}`}>
      {level}
    </span>
  );
}

export function SeverityBadge({ severity }) {
  return <RiskBadge level={SEVERITY_TO_LEVEL[severity] || "Low"} />;
}

// Circular score gauge drawn with SVG
export function ScoreGauge({ score, level, size = 140 }) {
  const s = LEVEL_STYLES[level] || LEVEL_STYLES.Low;
  const r = 52;
  const c = 2 * Math.PI * r;
  return (
    <svg width={size} height={size} viewBox="0 0 120 120" role="img" aria-label={`Risk score ${score} of 100`}>
      <circle cx="60" cy="60" r={r} fill="none" stroke="#1e2a45" strokeWidth="10" />
      <circle
        cx="60" cy="60" r={r} fill="none" stroke={s.stroke} strokeWidth="10" strokeLinecap="round"
        strokeDasharray={`${(score / 100) * c} ${c}`} transform="rotate(-90 60 60)"
      />
      <text x="60" y="58" textAnchor="middle" className="fill-white" style={{ fontSize: 30, fontWeight: 700 }}>
        {score}
      </text>
      <text x="60" y="78" textAnchor="middle" className="fill-slate-400" style={{ fontSize: 11 }}>
        / 100
      </text>
    </svg>
  );
}

const STATUS = {
  passed: { icon: CheckCircle2, cls: "text-green-400", label: "Passed" },
  flagged: { icon: XCircle, cls: "text-red-400", label: "Flagged" },
  unavailable: { icon: CircleSlash, cls: "text-slate-400", label: "Unavailable" },
  skipped: { icon: MinusCircle, cls: "text-slate-500", label: "Not applicable" },
};

export function StatusPill({ status }) {
  const s = STATUS[status] || STATUS.skipped;
  const Icon = s.icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${s.cls}`}>
      <Icon size={14} /> {s.label}
    </span>
  );
}

export function Spinner({ text }) {
  return (
    <div className="flex items-center gap-3 text-slate-300" role="status">
      <Loader2 className="animate-spin text-blue-400" size={20} />
      <span className="text-sm">{text}</span>
    </div>
  );
}

export function ErrorBox({ message }) {
  if (!message) return null;
  return (
    <div className="flex items-start gap-3 rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200" role="alert">
      <AlertTriangle size={18} className="mt-0.5 shrink-0 text-red-400" />
      <span>{message}</span>
    </div>
  );
}

export const TYPE_LABELS = { url: "URL", email: "Email", website: "Website" };

export function formatTime(ts) {
  try {
    return new Date(ts).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  } catch {
    return ts;
  }
}
