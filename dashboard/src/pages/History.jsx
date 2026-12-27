import { useState } from "react";
import { useApi } from "../api.js";
import ScanTable from "../components/ScanTable.jsx";

const FILTERS = [["", "All"], ["malicious", "Malicious"], ["suspicious", "Suspicious"], ["clean", "No threats"], ["inconclusive", "Inconclusive"]];
const groupOf = (scan) => (scan.status === "failed" && !["malicious", "suspicious"].includes(scan.verdict) ? "inconclusive" : scan.verdict);

export default function History() {
  const { data: scans, error } = useApi("/api/scans", 5000);
  const [filter, setFilter] = useState("");
  const [search, setSearch] = useState("");
  const [ranked, setRanked] = useState(false);
  const needle = search.trim().toLowerCase();
  const all = scans || [];
  const shown = all.filter((s) => (!filter || groupOf(s) === filter)
    && (!needle || `${s.id} ${s.file_name} ${s.sha256}`.toLowerCase().includes(needle)));
  // Runs that could not be ranked come before the harmless ones: they may still hide something.
  const rank = (s) => (s.threat ? s.threat.level ?? 0.5 : -1);
  if (ranked) shown.sort((a, b) => rank(b) - rank(a) || b.id - a.id);

  return (
    <main className="page">
      <h2 className="page-title">History</h2>
      <div className="history-tools">
        <div className="segmented" role="group" aria-label="Verdict">
          {FILTERS.map(([value, label]) => (
            <button key={value} className={filter === value ? "on" : ""} aria-pressed={filter === value} onClick={() => setFilter(value)}>
              {label} <span className="muted small">{value ? all.filter((s) => groupOf(s) === value).length : all.length}</span>
            </button>
          ))}
        </div>
        <button className="button" aria-pressed={ranked} onClick={() => setRanked(!ranked)}>{ranked ? "Newest first" : "Most dangerous first"}</button>
        <span className="spacer" />
        <input className="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="File name or SHA-256" aria-label="Search scans" />
      </div>
      {error && <p className="notice bad">{error}</p>}
      <div className="card">
        {shown.length ? <ScanTable scans={shown} />
          : <p className="empty">{!scans ? "Loading…" : all.length ? "No scan matches." : <>No scans yet. <a href="#/">Start the first one.</a></>}</p>}
      </div>
    </main>
  );
}
