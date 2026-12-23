import { useEffect, useState } from "react";
import { duration, useApi } from "../api.js";
import Icon from "../components/Icon.jsx";
import { SEVERITY } from "../events.js";
import { useLive } from "../useLive.js";

const STAGES = ["Reset the VM", "Start Windows", "Prepare the program", "Run the program", "Reset and write the report"];
const R = 88;
const RING = 2 * Math.PI * R;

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

  const stop = async () => {
    setStopping(true);
    const reply = await fetch(`/api/analyses/${id}/stop`, { method: "POST" }).catch(() => null);
    if (!reply?.ok) setStopping(false);
  };

  return (
    <main className="page narrow progress">
      <h2 className="page-title">{analysis.file_name}</h2>
      <div className={`ring ${counting ? "" : "busy"}`} role="timer"
        aria-label={counting ? `${duration(left)} left` : `${STAGES[stage.index]}, ${duration(elapsed)}`}>
        <svg width="200" height="200" viewBox="0 0 200 200" aria-hidden="true">
          <circle cx="100" cy="100" r={R} className="ring-track" />
          <circle cx="100" cy="100" r={R} className="ring-value" strokeDasharray={RING}
            strokeDashoffset={counting ? RING * (1 - left / analysis.timeout_s) : RING * 0.75} />
        </svg>
        <div className="ring-text">
          <strong>{duration(counting ? left : elapsed)}</strong>
          <span className="muted">{counting ? "left" : "elapsed"}</span>
        </div>
      </div>
      <p className="muted">{stopping ? "Stopping and resetting the VM." : hint}</p>

      <ol className="stages">
        {STAGES.map((label, i) => (
          <li key={label} className={i < stage.index ? "done" : i === stage.index ? "on" : ""}
            aria-current={i === stage.index ? "step" : undefined}>
            <span className="stage-dot">{i < stage.index ? <Icon name="tick" size={14} /> : i + 1}</span> {label}
          </li>
        ))}
      </ol>

      {detections.length > 0 && (
        <div className="live-found" aria-live="polite">
          {detections.map((d) => (
            <span key={d.rule_id} className={`sev ${d.severity}`}><Icon name={SEVERITY[d.severity]?.icon || "warn"} size={13} /> {d.title}</span>
          ))}
        </div>
      )}
      {error && <p className="notice bad">{error}</p>}

      <div className="progress-actions">
        <a className="button" href={`#/live/${id}`}>Watch live</a>
        {data.can_stop && stage.index < 4 && <button className="button" disabled={stopping} onClick={stop}>Stop scan</button>}
        <span className="muted small">Total {duration(total)}</span>
      </div>
    </main>
  );
}
