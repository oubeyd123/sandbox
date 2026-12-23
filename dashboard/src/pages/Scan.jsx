import { useRef, useState } from "react";
import { fileSize, startScan, useApi } from "../api.js";
import Icon from "../components/Icon.jsx";
import ScanTable from "../components/ScanTable.jsx";

const LIMITS = [[30, "30 s"], [60, "1 min"], [120, "2 min"], [300, "5 min"], [600, "10 min"]];

export default function Scan({ scanner }) {
  const [file, setFile] = useState(null);
  const [limit, setLimit] = useState(120);
  const [admin, setAdmin] = useState(false);
  const [fakeInternet, setFakeInternet] = useState(true);
  const [over, setOver] = useState(false);
  const [sent, setSent] = useState(null); // upload progress 0–1 while sending
  const [error, setError] = useState(null);
  const input = useRef(null);
  const { data: vm } = useApi("/api/vm", 15000);
  const { data: scans } = useApi("/api/scans", 5000);

  const choose = (files) => {
    setError(null);
    if (!files?.length) return;
    if (files.length > 1) setError("One file at a time.");
    else if (!files[0].name.toLowerCase().endsWith(".exe")) setError("Only .exe files can be analyzed.");
    else setFile(files[0]);
  };

  const start = async () => {
    setError(null);
    setSent(0);
    try {
      location.hash = `/scan/${await startScan(file, limit, admin, fakeInternet, setSent)}`;
    } catch (problem) {
      setError(problem.message);
      setSent(null);
    }
  };

  const blocked = !scanner?.enabled || scanner.busy || vm?.ready === false;
  return (
    <main className="page narrow">
      <h2 className="page-title">Analyze a program</h2>

      {scanner && !scanner.enabled && (
        <p className="notice"><Icon name="warn" /> Scans can't be started here while analyze.py is running. Start main.py instead.</p>
      )}
      {vm?.problems.map((problem) => <p key={problem} className="notice"><Icon name="warn" /> {problem}</p>)}

      <div className={`drop ${over ? "over" : ""} ${file ? "has-file" : ""}`}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOver(false); }}
        onDrop={(e) => { e.preventDefault(); setOver(false); if (sent == null) choose(e.dataTransfer.files); }}>
        <input ref={input} type="file" accept=".exe" aria-label="Program to analyze" hidden
          onChange={(e) => { choose(e.target.files); e.target.value = ""; }} />
        <span className="drop-icon"><Icon name={file ? "app" : "upload"} size={30} /></span>
        {file ? (
          <>
            <strong className="drop-name">{file.name}</strong>
            <span className="muted">{fileSize(file.size)}</span>
            {sent == null && <button className="link" onClick={() => input.current.click()}>Choose another file</button>}
          </>
        ) : (
          <>
            <strong>Drop an .exe here</strong>
            <button className="link" onClick={() => input.current.click()}>or choose a file</button>
          </>
        )}
      </div>

      {error && <p className="notice bad" role="alert"><Icon name="alert" /> {error}</p>}

      <div className="scan-options">
        <span id="limit-label" className="muted">Time limit</span>
        <div className="segmented" role="group" aria-labelledby="limit-label">
          {LIMITS.map(([seconds, label]) => (
            <button key={seconds} className={limit === seconds ? "on" : ""} aria-pressed={limit === seconds}
              onClick={() => setLimit(seconds)}>{label}</button>
          ))}
        </div>
        <span className="spacer" />
        <button className="primary" disabled={!file || blocked || sent != null} onClick={start}>
          {sent != null ? `Sending ${Math.round(sent * 100)}%` : scanner?.busy ? "A scan is running" : "Start scan"}
        </button>
      </div>
      <label className="admin-switch">
        <input type="checkbox" checked={fakeInternet} disabled={sent != null} onChange={(e) => setFakeInternet(e.target.checked)} />
        <span>
          <strong>Fake internet</strong>
          <span className="muted small">
            {fakeInternet
              ? "On: the program believes it is online. Every server it contacts is answered by the sandbox and recorded; nothing leaves your PC."
              : "Off: the VM has no network. A program that needs the internet may stop early."}
          </span>
        </span>
      </label>
      <label className={`admin-switch ${admin ? "on" : ""}`}>
        <input type="checkbox" checked={admin} disabled={sent != null} onChange={(e) => setAdmin(e.target.checked)} />
        <span>
          <strong>Run as administrator</strong>
          <span className="muted small">
            {admin
              ? "Shows everything the program can do, but it can also attack the sandbox. Use it for a program that seems to hold back."
              : "Off: the program runs as a normal user. It can't touch the sandbox, and its attempts at admin actions are still seen."}
          </span>
        </span>
      </label>
      <p className="muted small">The VM goes back to its clean snapshot first. Anything open in it is lost.</p>

      {scans?.length > 0 && (
        <section className="recent">
          <div className="section-head"><h3>Recent scans</h3><a href="#/history">See all</a></div>
          <div className="card"><ScanTable scans={scans.slice(0, 5)} /></div>
        </section>
      )}
    </main>
  );
}
