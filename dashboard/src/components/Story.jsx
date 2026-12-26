import { useState } from "react";
import { SEVERITY } from "../events.js";
import Icon from "./Icon.jsx";

const AREA_ICONS = { files: "file", startup: "history", safety: "shield", secrets: "key", internet: "globe", hiding: "mask" };
const FEW = 3; // examples shown before "Show all"
const SQUARES = 60; // more files than this are drawn as a bar

const offset = (s) => (s == null ? "" : s < 60 ? `${Math.round(s)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`);

// What the program touched, at a glance. A touched area filters the story below.
export function Areas({ areas, active, onPick }) {
  return (
    <div className="areas card">
      {areas.map((a) => (
        <button key={a.id} className={`area ${a.severity || "quiet"} ${active === a.id ? "on" : ""}`}
          disabled={!a.severity} aria-pressed={active === a.id} onClick={() => onPick(active === a.id ? null : a.id)}>
          <span className="area-icon"><Icon name={AREA_ICONS[a.id]} size={20} /></span>
          <span className="area-text">
            <strong>{a.label}</strong>
            <span>{a.text}</span>
          </span>
          {a.severity && a.severity !== "info" && <Icon name={SEVERITY[a.severity].icon} title={SEVERITY[a.severity].label} />}
        </button>
      ))}
    </div>
  );
}

// "20 of 20 files", drawn: one square per file.
function FileShare({ touched, total }) {
  return (
    <div className="share">
      {total <= SQUARES ? (
        <span className="squares" aria-hidden="true">
          {Array.from({ length: total }, (_, i) => <i key={i} className={i < touched ? "hit" : ""} />)}
        </span>
      ) : <span className="share-bar" aria-hidden="true"><i style={{ width: `${(100 * touched) / total}%` }} /></span>}
      <span><strong>{touched}</strong> of {total} test files</span>
    </div>
  );
}

function Step({ step, onProcess }) {
  const [open, setOpen] = useState(false);
  const shown = open ? step.examples : step.examples.slice(0, FEW);
  return (
    <li className={`step ${step.severity}`}>
      <span className="step-time">{offset(step.after_s)}</span>
      <span className="step-dot"><Icon name={step.severity === "info" ? "tick" : SEVERITY[step.severity].icon} size={14} /></span>
      <div className="step-body">
        <h4>{step.title} {step.severity !== "info" && <span className={`sev ${step.severity}`}>{SEVERITY[step.severity].label}</span>}</h4>
        <p>{step.why}</p>
        {step.files && <FileShare {...step.files} />}
        {shown.length > 0 && (
          <ul className="examples">
            {shown.map((x) => (
              <li key={x.id}>
                <span className={x.to ? "old" : ""}>{x.text}</span>
                {x.to && <><Icon name="arrow" size={14} title="became" /><span className="new-name">{x.to}</span></>}
              </li>
            ))}
          </ul>
        )}
        <div className="step-foot">
          {step.examples.length > FEW && (
            <button className="link" onClick={() => setOpen(!open)}>{open ? "Show less" : `Show all ${step.examples.length}`}</button>
          )}
          {open && step.count > step.examples.length && <span className="muted">{step.count - step.examples.length} more in the report</span>}
          {step.by.map((name, i) => (
            <button key={name} className="proc-link" onClick={() => onProcess(step.pids[i])} title="Show it in the picture below">{name}</button>
          ))}
        </div>
      </div>
    </li>
  );
}

export function Steps({ story, fileName, area, onClear, onProcess }) {
  const steps = area ? story.steps.filter((s) => s.area === area) : story.steps;
  const { ended } = story;
  return (
    <>
      <div className="section-head">
        <h3>What happened</h3>
        {area && <button className="link" onClick={onClear}>Show all steps</button>}
      </div>
      <ol className="story">
        {!area && (
          <li className="step edge-step">
            <span className="step-time">0 s</span><span className="step-dot"><Icon name="app" size={14} /></span>
            <div className="step-body"><h4>{fileName} started</h4></div>
          </li>
        )}
        {steps.map((s) => <Step key={s.rule || "children"} step={s} onProcess={onProcess} />)}
        {!area && (
          <li className="step edge-step">
            <span className="step-time">{offset(ended.after_s)}</span><span className="step-dot"><Icon name={ended.by_itself ? "tick" : "clock"} size={14} /></span>
            <div className="step-body"><h4>{ended.by_itself ? "It ended by itself" : "Fennec stopped watching"}</h4></div>
          </li>
        )}
      </ol>
      {story.together && !area && <p className="notice bad"><Icon name="alert" /> <span>Taken together, this is malware behaviour: {story.together}.</span></p>}
    </>
  );
}
