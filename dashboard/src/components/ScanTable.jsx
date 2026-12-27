import { ACTIVE, fileSize } from "../api.js";
import ThreatLevel from "./ThreatLevel.jsx";
import VerdictBadge from "./VerdictBadge.jsx";

const isActive = (scan) => ACTIVE.includes(scan.status);

export default function ScanTable({ scans }) {
  return (
    <div className="table-wrap">
      <table className="scans">
        <thead><tr><th>Scan</th><th>File</th><th>Verdict</th><th>Threat level</th><th>What was found</th><th>Ran for</th><th>Date</th></tr></thead>
        <tbody>
          {scans.map((scan) => {
            const href = `#/${isActive(scan) ? "scan" : "result"}/${scan.id}`;
            const found = scan.findings.map((f) => f.title).join(", ");
            return (
              <tr key={scan.id} onClick={(e) => { if (!e.target.closest("a")) location.hash = href.slice(1); }}>
                <td className="muted">{scan.id}</td>
                <td title={`SHA-256 ${scan.sha256}`}><a href={href}>{scan.file_name}</a> <span className="muted small">{fileSize(scan.size)}</span></td>
                <td><VerdictBadge scan={scan} /></td>
                <td><ThreatLevel threat={scan.threat} /></td>
                <td title={found || scan.error || ""}>{found || <span className="muted">{scan.error || "–"}</span>}</td>
                <td>{scan.elapsed_s == null ? "–" : `${Math.round(scan.elapsed_s)} s`}</td>
                <td className="muted">{new Date(scan.created_at).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
