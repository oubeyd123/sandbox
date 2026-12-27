import { useRef, useState } from "react";
import { fileSize, post, startScan, useApi } from "../api.js";
import Icon from "../components/Icon.jsx";
import ScanTable from "../components/ScanTable.jsx";

const LIMITS = [[30, "30 s"], [60, "1 min"], [120, "2 min"], [300, "5 min"], [600, "10 min"]];

export default function Scan({ scanner }) {
  const [picks, setPicks] = useState([]); // files to scan
  const [limit, setLimit] = useState(120);
  const [admin, setAdmin] = useState(false);
  const [fakeInternet, setFakeInternet] = useState(true);
  const [over, setOver] = useState(false);
  const [sent, setSent] = useState(null); // upload progress 0–1 while sending, over all files
  const [error, setError] = useState(null);
  const [asking, setAsking] = useState(false);
  const input = useRef(null);
  const [picked, setPicked] = useState(null); // hypervisor chosen here; until then the server's
  const { data: vms } = useApi("/api/vms");
  const machine = picked || vms?.current;
  const { data: vm } = useApi(machine ? `/api/vm?vm=${machine}` : "/api/vm", 15000);
  const { data: scans } = useApi("/api/scans", 5000);

  const choose = (files) => {
    setError(null);
    if (!files?.length) return;
    const programs = [...files].filter((f) => f.name.toLowerCase().endsWith(".exe"));
    if (programs.length < files.length) setError(programs.length ? "Only the .exe files were taken." : "Only .exe files can be analyzed.");
    if (programs.length) setPicks(programs);
  };

  const start = async () => {
    setError(null);
    setSent(0);
    const queue = picks.length > 1 || waits;
    let done = 0;
    try {
      for (const file of picks) {
        const id = await startScan(file, limit, admin, fakeInternet, picked, queue, (part) => setSent((done + part) / picks.length));
        done += 1;
        if (!queue) location.hash = `/scan/${id}`;
      }
      setPicks([]);
    } catch (problem) {
      setPicks(picks.slice(done)); // the ones before it are in the queue
      setError(`${picks[done].name}: ${problem.message}`);
    }
    setSent(null);
  };

  const ask = async (url) => {
    setError(null);
    setAsking(true);
    try {
      await post(url);
    } catch (problem) {
      setError(problem.message);
    }
    setAsking(false);
  };

  const startManual = async () => {
    setError(null);
    setAsking(true);
    try {
      const reply = await fetch("/api/scans/manual", { method: "POST" });
      const body = await reply.json();
      if (!reply.ok) throw new Error(body.detail);
      location.hash = `/live/${body.id}`;
    } catch (problem) {
      setError(problem.message);
    }
    setAsking(false);
  };

  const waits = Boolean(scanner?.busy || scanner?.queue?.length);
  const blocked = !scanner?.enabled || Boolean(scanner.blocked) || vm?.ready === false;
  const longest = vms?.choices.find((c) => c.id === machine)?.max_timeout ?? 3600;
  const pickMachine = (choice) => {
    setPicked(choice.id);
    if (limit > choice.max_timeout) setLimit(LIMITS.findLast(([seconds]) => seconds <= choice.max_timeout)[0]);
  };
  const file = picks[0];
  const size = picks.reduce((sum, f) => sum + f.size, 0);
  return (
    <main className="page narrow">
      <h2 className="page-title">Analyze a program</h2>

      {scanner && !scanner.enabled && (
        <p className="notice"><Icon name="warn" /> Scans can't be started here while analyze.py is running. Start main.py instead.</p>
      )}
      {scanner?.blocked && (
        <p className="notice bad" role="alert"><Icon name="alert" /> No scan can start. {scanner.blocked}
          <button className="link" disabled={asking} onClick={() => ask("/api/scanner/recheck")}>{asking ? "Checking" : "Check again"}</button>
        </p>
      )}
      {vm?.problems.map((problem) => <p key={problem} className="notice"><Icon name="warn" /> {problem}</p>)}

      <div className="card scan-form">
        <div className={`drop ${over ? "over" : ""}`}
          onDragOver={(e) => { e.preventDefault(); setOver(true); }}
          onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOver(false); }}
          onDrop={(e) => { e.preventDefault(); setOver(false); if (sent == null) choose(e.dataTransfer.files); }}>
          <input ref={input} type="file" accept=".exe" multiple aria-label="Programs to analyze" hidden
            onChange={(e) => { choose(e.target.files); e.target.value = ""; }} />
          <img src="/fennec.png" width="104" height="104" alt="" />
          <div className="drop-text">
            <strong>{picks.length > 1 ? `${picks.length} programs` : file ? file.name : "Drop .exe files here"}</strong>
            <span className="muted">{file ? fileSize(size) : "It runs in the virtual machine, never on this PC."}</span>
          </div>
          {sent == null && <button className="button" onClick={() => input.current.click()}>{file ? "Change" : "Choose files"}</button>}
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
                  onClick={() => pickMachine(c)}>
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
            {LIMITS.filter(([seconds]) => seconds <= longest).map(([seconds, label]) => (
              <button key={seconds} className={limit === seconds ? "on" : ""} aria-pressed={limit === seconds}
                disabled={sent != null} onClick={() => setLimit(seconds)}>{label}</button>
            ))}
          </div>
        </div>
        {machine !== "kvm" && <label className="setting">{/* the KVM VM has no network at all */}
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
        </label>}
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
            {sent != null ? `Sending ${Math.round(sent * 100)}%` : waits ? "Add to queue" : picks.length > 1 ? `Start ${picks.length} scans` : "Start scan"}
          </button>
        </div>
      </div>

      {machine === "kvm" && (
        <div className="card scan-form">
          <div className="setting">
            <span className="setting-text">
              <strong>Manual session</strong>
              <span className="muted small">Opens the virtual machine with a menu of harmless samples. You start them; this page shows what they do, live.</span>
            </span>
            <button className="button" disabled={blocked || waits || asking || sent != null} onClick={startManual}>Open the VM</button>
          </div>
        </div>
      )}

      {scanner?.queue?.length > 0 && (
        <section>
          <div className="section-head"><h3>Waiting ({scanner.queue.length})</h3>
            {scanner.paused && <button className="button" disabled={asking} onClick={() => ask("/api/queue/resume")}>Start the queue</button>}
          </div>
          <div className="card block">
            {scanner.paused && <p className="muted">The queue is on hold until you start it.</p>}
            <ol className="queue">
              {scanner.queue.map((q) => (
                <li key={q.id}><a href={`#/scan/${q.id}`}>{q.file_name}</a>
                  <button className="link" disabled={asking} onClick={() => ask(`/api/analyses/${q.id}/stop`)}>Take out</button></li>
              ))}
            </ol>
          </div>
        </section>
      )}

      {scans?.length > 0 && (
        <section>
          <div className="section-head"><h3>Recent scans</h3><a href="#/history">See all</a></div>
          <div className="card"><ScanTable scans={scans.filter((s) => s.status !== "queued").slice(0, 5)} /></div>
        </section>
      )}
    </main>
  );
}
