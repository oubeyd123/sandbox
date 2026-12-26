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
  const [picked, setPicked] = useState(null); // hypervisor chosen here; until then the server's
  const { data: vms } = useApi("/api/vms");
  const machine = picked || vms?.current;
  const { data: vm } = useApi(machine ? `/api/vm?vm=${machine}` : "/api/vm", 15000);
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
      location.hash = `/scan/${await startScan(file, limit, admin, fakeInternet, picked, setSent)}`;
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

      <div className="card scan-form">
        <div className={`drop ${over ? "over" : ""}`}
          onDragOver={(e) => { e.preventDefault(); setOver(true); }}
          onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOver(false); }}
          onDrop={(e) => { e.preventDefault(); setOver(false); if (sent == null) choose(e.dataTransfer.files); }}>
          <input ref={input} type="file" accept=".exe" aria-label="Program to analyze" hidden
            onChange={(e) => { choose(e.target.files); e.target.value = ""; }} />
          <img src="/fennec.png" width="104" height="104" alt="" />
          <div className="drop-text">
            <strong>{file ? file.name : "Drop an .exe here"}</strong>
            <span className="muted">{file ? fileSize(file.size) : "It runs in the virtual machine, never on this PC."}</span>
          </div>
          {sent == null && <button className="button" onClick={() => input.current.click()}>{file ? "Change file" : "Choose a file"}</button>}
        </div>

        {error && <p className="notice bad" role="alert"><Icon name="alert" /> {error}</p>}

        {vms?.current && (
          <div className="setting">
            <span className="setting-text">
              <strong id="vm-label">Virtual machine</strong>
              <span className="muted small">
                {vms.choices.filter((c) => c.unavailable).map((c) => `${c.unavailable}.`).join(" ")
                  || "Which one runs the program. Each has its own clean snapshot."}
              </span>
            </span>
            <div className="vm-choices" role="group" aria-labelledby="vm-label">
              {vms.choices.map((c) => (
                <button key={c.id} className={machine === c.id ? "on" : ""} aria-pressed={machine === c.id}
                  disabled={sent != null || (Boolean(c.unavailable) && machine !== c.id)} title={c.unavailable || ""}
                  onClick={() => setPicked(c.id)}>
                  <img src={`/vm-${c.id}.png`} alt="" onError={(e) => { e.currentTarget.hidden = true; }} />
                  <span className={c.id === "kvm" ? "in-logo" : ""}>{c.label}</span>
                </button>
              ))}
            </div>
          </div>
        )}
        <div className="setting">
          <span className="setting-text">
            <strong id="limit-label">Time limit</strong>
            <span className="muted small">The scan ends earlier if the program finishes.</span>
          </span>
          <div className="segmented" role="group" aria-labelledby="limit-label">
            {LIMITS.map(([seconds, label]) => (
              <button key={seconds} className={limit === seconds ? "on" : ""} aria-pressed={limit === seconds}
                disabled={sent != null} onClick={() => setLimit(seconds)}>{label}</button>
            ))}
          </div>
        </div>
        <label className="setting">
          <span className="setting-text">
            <strong>Fake internet</strong>
            <span className="muted small">
              {fakeInternet
                ? "The program believes it is online. Fennec answers and records its requests; nothing leaves this PC."
                : "The VM has no network. A program that needs the internet may stop early."}
            </span>
          </span>
          <input className="toggle" type="checkbox" role="switch" checked={fakeInternet} disabled={sent != null}
            onChange={(e) => setFakeInternet(e.target.checked)} />
        </label>
        <label className="setting">
          <span className="setting-text">
            <strong>Run as administrator</strong>
            <span className="muted small">
              {admin
                ? "Shows everything the program can do, but it can also attack the monitoring inside the VM."
                : "The program runs as a normal user. Its attempts at admin actions are still seen."}
            </span>
          </span>
          <input className="toggle" type="checkbox" role="switch" checked={admin} disabled={sent != null}
            onChange={(e) => setAdmin(e.target.checked)} />
        </label>
        <div className="scan-submit">
          <p className="muted small">The VM is reset to its clean snapshot first. Anything open in it is lost.</p>
          <button className="primary" disabled={!file || blocked || sent != null} onClick={start}>
            {sent != null ? `Sending ${Math.round(sent * 100)}%` : scanner?.busy ? "A scan is running" : "Start scan"}
          </button>
        </div>
      </div>

      {scans?.length > 0 && (
        <section>
          <div className="section-head"><h3>Recent scans</h3><a href="#/history">See all</a></div>
          <div className="card"><ScanTable scans={scans.slice(0, 5)} /></div>
        </section>
      )}
    </main>
  );
}
