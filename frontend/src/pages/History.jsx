import { useCallback, useEffect, useState } from "react";
import { api } from "../api.js";
import InvestigationTable from "../components/InvestigationTable.jsx";
import { ErrorBox, Spinner } from "../components/ui.jsx";

const PAGE = 25;

export default function History() {
  const [items, setItems] = useState(null);
  const [type, setType] = useState("");
  const [level, setLevel] = useState("");
  const [page, setPage] = useState(0);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    setError("");
    api.listInvestigations({ limit: PAGE + 1, offset: page * PAGE, type, level })
      .then(setItems)
      .catch((e) => setError(e.message));
  }, [type, level, page]);

  useEffect(() => { load(); }, [load]);

  async function handleDelete(item) {
    if (!window.confirm(`Delete investigation #${item.id} from history?`)) return;
    try {
      await api.deleteInvestigation(item.id);
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  const hasNext = items && items.length > PAGE;
  const select = "rounded-lg border border-ink-600 bg-ink-850 px-3 py-2 text-sm text-slate-200 outline-none focus:border-blue-500";

  return (
    <div className="space-y-5 pt-4">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Investigation history</h1>
          <p className="text-sm text-slate-400">Every investigation is stored locally in SQLite. Click a row to open its report.</p>
        </div>
        <div className="flex gap-2">
          <select aria-label="Filter by type" className={select} value={type} onChange={(e) => { setType(e.target.value); setPage(0); }}>
            <option value="">All types</option>
            <option value="url">URL</option>
            <option value="email">Email</option>
            <option value="website">Website</option>
          </select>
          <select aria-label="Filter by risk level" className={select} value={level} onChange={(e) => { setLevel(e.target.value); setPage(0); }}>
            <option value="">All risk levels</option>
            <option>Critical</option>
            <option>High</option>
            <option>Medium</option>
            <option>Low</option>
          </select>
        </div>
      </div>

      <ErrorBox message={error} />
      <div className="card">
        {items === null && !error ? <div className="p-6"><Spinner text="Loading history…" /></div>
          : items && <InvestigationTable items={items.slice(0, PAGE)} onDelete={handleDelete} />}
      </div>

      {(page > 0 || hasNext) && (
        <div className="flex justify-end gap-2">
          <button className="btn-ghost" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>Previous</button>
          <button className="btn-ghost" disabled={!hasNext} onClick={() => setPage((p) => p + 1)}>Next</button>
        </div>
      )}
    </div>
  );
}
