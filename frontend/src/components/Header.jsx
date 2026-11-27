import { NavLink, Link } from "react-router-dom";
import { ShieldCheck } from "lucide-react";

const links = [
  { to: "/", label: "Dashboard", end: true },
  { to: "/investigate/url", label: "URL" },
  { to: "/investigate/email", label: "Email" },
  { to: "/investigate/website", label: "Website" },
  { to: "/history", label: "History" },
];

export default function Header() {
  return (
    <header className="sticky top-0 z-20 border-b border-ink-700 bg-ink-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <Link to="/" className="flex items-center gap-2.5">
          <span className="grid h-9 w-9 place-items-center rounded-lg border border-blue-500/40 bg-blue-500/10">
            <ShieldCheck size={20} className="text-blue-400" />
          </span>
          <span className="text-lg font-bold tracking-tight text-white">
            Phish<span className="text-blue-400">Trace</span>
          </span>
        </Link>
        <nav className="flex flex-wrap gap-1 text-sm">
          {links.map((l) => (
            <NavLink
              key={l.to}
              to={l.to}
              end={l.end}
              className={({ isActive }) =>
                `rounded-md px-3 py-1.5 font-medium transition ${
                  isActive ? "bg-ink-800 text-white" : "text-slate-400 hover:text-white"
                }`
              }
            >
              {l.label}
            </NavLink>
          ))}
        </nav>
      </div>
    </header>
  );
}
