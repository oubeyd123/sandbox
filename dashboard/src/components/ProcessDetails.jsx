import { SEVERITY, baseName, clock, processIcon } from "../events.js";
import Icon from "./Icon.jsx";

const TILES = [
  ["net", "network", "Connections", "connections"],
  ["dns", "dns", "DNS", "dns"],
  ["file", "file", "Files", "files"],
  ["reg", "registry", "Registry", "registry"],
];

export default function ProcessDetails({ node, parent, onTab, onClose, detections }) {
  if (!node) {
    return (
      <div className="details-empty">
        <Icon name="app" size={28} />
        <p>Click a process in the graph to see what it did.</p>
      </div>
    );
  }
  const icon = processIcon(node.name);
  return (
    <div className="details">
      <div className="details-head">
        <span className={`gicon big ${icon}`}><Icon name={icon} size={24} /></span>
        <div className="details-title">
          <strong title={node.image || ""}>{node.name}</strong>
          <span className="chips">
            <span className="chip">PID {node.pid}</span>
            {node.isNew && <span className="chip accent">New</span>}
            <span className={`chip ${node.ended ? "" : "good"}`}>{node.ended ? "Ended" : "Running"}</span>
          </span>
        </div>
        <button className="tool" onClick={onClose} title="Close"><Icon name="close" /></button>
      </div>

      {detections.length > 0 && (
        <button className="found" onClick={() => onTab("detections")}>
          {detections.map((d) => (
            <span key={d.rule_id} className={`sev ${d.severity}`}>
              <Icon name={SEVERITY[d.severity]?.icon || "warn"} size={13} /> {d.title}
            </span>
          ))}
        </button>
      )}

      <div className="tiles">
        {TILES.map(([key, icon2, label, tab]) => (
          <button key={key} className={`tile ${node.counts[key] ? "" : "zero"}`} onClick={() => onTab(tab)}>
            <Icon name={icon2} size={14} />
            <strong>{node.counts[key]}</strong>
            <span>{label}</span>
          </button>
        ))}
      </div>

      <dl className="facts">
        <dt>Parent</dt><dd>{parent ? `${parent.name} (${parent.pid})` : baseName(null)}</dd>
        <dt>Started</dt><dd>{node.isNew ? clock(node.started) : "Before the session"}</dd>
        {node.ended && (<><dt>Ended</dt><dd>{clock(node.ended)}</dd></>)}
        {node.user && (<><dt>User</dt><dd>{node.user}</dd></>)}
        {node.integrity && (<><dt>Integrity</dt><dd>{node.integrity}</dd></>)}
      </dl>
      {node.commandLine && (
        <details className="cmd">
          <summary>Command line</summary>
          <code>{node.commandLine}</code>
        </details>
      )}
      {node.image && <p className="path muted" title={node.image}>{node.image}</p>}
    </div>
  );
}
