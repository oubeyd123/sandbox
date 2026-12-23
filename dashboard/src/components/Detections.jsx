import { useState } from "react";
import { KINDS, SEVERITY, clock, mitreUrl, summary } from "../events.js";
import Icon from "./Icon.jsx";

// The matched rules, worst first. Each opens to show the events that triggered it.
export default function Detections({ detections, eventsById, procs, nodes, onSelectProcess, monitoring, owner, selectedKey }) {
  const [open, setOpen] = useState(() => new Set());
  const toggle = (id) =>
    setOpen((old) => {
      const next = new Set(old);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });

  if (!detections.length) {
    return (
      <div className="no-detections">
        <Icon name="check" size={22} />
        <p>{monitoring ? "No suspicious behaviour so far." : "No suspicious behaviour was seen."}</p>
      </div>
    );
  }
  return (
    <ul className="detections">
      {detections.map((d) => {
        const severity = SEVERITY[d.severity] || { label: d.severity, icon: "warn" };
        const isOpen = open.has(d.rule_id);
        const url = mitreUrl(d.mitre);
        const keys = [...(procs.get(d.rule_id) || [])];
        return (
          <li key={d.rule_id} className={`detection ${d.severity}`}>
            <div className="detection-row">
              <button className="detection-toggle" onClick={() => toggle(d.rule_id)} aria-expanded={isOpen}>
                <span className={`chevron ${isOpen ? "open" : ""}`}><Icon name="chevron" size={14} /></span>
                <span className={`sev ${d.severity}`}><Icon name={severity.icon} size={14} /> {severity.label}</span>
                <strong>{d.title}</strong>
                <span className="muted why">{d.why}</span>
              </button>
              {keys.slice(0, 3).map((key) => nodes.get(key) && (
                <button key={key} className="proc-link" onClick={() => onSelectProcess(key)} title="Show in the graph">
                  {nodes.get(key).name} <span className="muted">{nodes.get(key).pid}</span>
                </button>
              ))}
              {keys.length > 3 && <span className="muted small">+{keys.length - 3}</span>}
              {d.mitre && (url
                ? <a className="mitre" href={url} target="_blank" rel="noopener noreferrer" title="MITRE ATT&CK technique">{d.mitre}</a>
                : <span className="mitre">{d.mitre}</span>)}
              <span className="count" title="Events that triggered this rule">{d.event_ids.length}</span>
            </div>
            {isOpen && (
              <table className="evidence">
                <tbody>
                  {d.event_ids.map((id) => {
                    const e = eventsById.get(id);
                    if (!e || (selectedKey && owner.get(id) !== selectedKey)) return null;
                    return (
                      <tr key={id}>
                        <td className="time">{clock(e.ts)}</td>
                        <td><span className={`badge ${e.kind}`}>{KINDS[e.kind]}</span></td>
                        <td title={summary(e)}>{summary(e)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </li>
        );
      })}
    </ul>
  );
}
