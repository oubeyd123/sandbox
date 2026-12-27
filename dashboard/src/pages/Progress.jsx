import { useEffect, useState } from "react";
import { duration, post, useApi } from "../api.js";
import Icon from "../components/Icon.jsx";
import { SEVERITY } from "../events.js";
import { useLive } from "../useLive.js";

const STAGES = ["Reset the VM", "Start Windows", "Prepare the program", "Run the program", "Reset and write the report"];

// Which stage the logged steps have reached, and when it began.
function stageOf(steps) {
  const at = (...names) => {
    const step = steps.find((s) => names.includes(s.step));
    return step && Date.parse(step.ts);
  };
  const ended = at("collection_ended", "failed");
  if (ended) return { index: 4, since: ended };
  const sample = at("sample_started");
  if (sample) return { index: 3, since: sample };
  const connected = at("agent_connected");
  if (connected) return { index: 2, since: connected };
  const booted = at("vm_started", "vm_before_skipped");
  if (booted) return { index: 1, since: booted };
  return { index: 0, since: steps[0] && Date.parse(steps[0].ts) };
}

export default function Progress({ id }) {
  const { data, error } = useApi(`/api/analyses/${id}/progress`, 1000);
  const { detections } = useLive(id);
  const [now, setNow] = useState(Date.now());
  const [stopping, setStopping] = useState(false);
  const [problem, setProblem] = useState(null);
  const done = data?.done;

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(timer);
  }, []);
  useEffect(() => {
    if (done) location.replace(`#/result/${id}`); // replace: Back does not return to the timer
  }, [done, id]);

  if (!data) return <main className="page narrow"><p className="empty">{error || "Loading…"}</p></main>;
  const { analysis, steps } = data;
  const queued = analysis.status === "queued";
  const stage = stageOf(steps);
  const elapsed = stage.since ? Math.max(0, (now - stage.since) / 1000) : 0;
  const total = Math.max(0, (now - Date.parse(analysis.created_at)) / 1000);
  const counting = stage.index === 3;
  const left = Math.max(0, analysis.timeout_s - elapsed);
  const hint = [
    "Going back to the clean snapshot.",
    "Usually takes about a minute.",
    "Windows is ready. Setting up file monitoring and copying the program: this can take a minute or two.",
    left > 0 ? "Ends earlier if the program finishes." : "Collecting the last events.",
    "Almost there.",
  ][stage.index];

  const end = async (how) => {
    setStopping(true);
    setProblem(null);
    try {
      await post(`/api/analyses/${id}/${how}`);
    } catch (reason) {
      setProblem(reason.message);
      setStopping(false);
    }
  };

  if (queued) {
    return (
      <main className="page narrow">
        <h2 className="page-title">{analysis.file_name}</h2>
        {(error || problem) && <p className="notice bad">{error || problem}</p>}
        <div className="card block">
          <h3>Waiting in the queue</h3>
          <p className="muted">It starts when the scans before it are done. You can close this page.</p>
          <div className="progress-actions">
            <a className="button" href="#/">See the queue</a>
            <button className="button" disabled={stopping} onClick={() => end("stop")}>Take it out</button>
          </div>
        </div>
      </main>
    );
  }

  return (
    <main className="page narrow">
      <h2 className="page-title">{analysis.file_name}</h2>
      {(error || problem) && <p className="notice bad" role="alert">{error || problem}</p>}
      <div className="card run">
        <section className="run-now">
          <h3>{stopping ? "Stopping" : STAGES[stage.index]}</h3>
          <div className="run-time" role="timer">
            {duration(counting ? left : elapsed)} <span>{counting ? "left" : "elapsed"}</span>
          </div>
          <div className={`bar ${counting ? "" : "busy"}`}>
            <span style={counting ? { width: `${100 * Math.min(1, elapsed / analysis.timeout_s)}%` } : undefined} />
          </div>
          <p className="muted">{stopping ? "Collecting the last events, then resetting the VM." : hint}</p>
          <span className="spacer" />
          <div className="progress-actions">
            <a className="button" href={`#/live/${id}`}>Watch live</a>
            {data.can_stop && stage.index < 4 && <button className="button" disabled={stopping} onClick={() => end("stop")}
              title="Ends the observation now and reports what was seen">Stop and report</button>}
            {data.can_force_off && stage.index < 4 && <button className="button danger" onClick={() => end("force-off")}
              title="Cuts the virtual machine's power at once. The last events may be missing.">Force off</button>}
            <span className="spacer" />
            <span className="muted small">Total {duration(total)}</span>
          </div>
        </section>
        <ol className="stages">
          {STAGES.map((label, i) => (
            <li key={label} className={i < stage.index ? "done" : i === stage.index ? "on" : ""}
              aria-current={i === stage.index ? "step" : undefined}>
              <span className="stage-dot">{i < stage.index && <Icon name="tick" size={11} />}</span> {label}
            </li>
          ))}
        </ol>
      </div>

      {detections.length > 0 && (
        <section className="card live-found" aria-live="polite">
          <h3>Seen so far</h3>
          <div>
            {detections.map((d) => (
              <span key={d.rule_id} className={`sev ${d.severity}`}><Icon name={SEVERITY[d.severity]?.icon || "warn"} size={13} /> {d.title}</span>
            ))}
          </div>
        </section>
      )}
    </main>
  );
}
