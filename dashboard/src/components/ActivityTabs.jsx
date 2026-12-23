import { useMemo, useState } from "react";
import { KINDS, baseName, clock, folderOf, processIcon, shortKey, summary } from "../events.js";
import Detections from "./Detections.jsx";
import FileAction from "./FileAction.jsx";
import Icon from "./Icon.jsx";

const LIMIT = 300;

function Proc({ e }) {
  const name = baseName(e.image);
  return (
    <span className="proc-cell" title={`${e.image || "?"} (PID ${e.pid ?? "?"})`}>
      <Icon name={processIcon(name)} size={13} /> {name}
    </span>
  );
}

const TABS = {
  connections: {
    label: "Connections", icon: "network", kinds: ["net_connect"],
    head: ["Time", "Process", "Protocol", "Destination", "Host"],
    row: (e) => [<Proc e={e} />, (e.data.protocol || "").toUpperCase(),
      <span className="mono">{e.data.dst_ip}:{e.data.dst_port}</span>, e.data.dst_host || "–"],
  },
  dns: {
    label: "DNS", icon: "dns", kinds: ["dns_query"],
    head: ["Time", "Process", "Domain", "Answer"],
    row: (e) => [<Proc e={e} />, <strong>{e.data.query}</strong>,
      e.data.results ? <span className="mono">{e.data.results}</span> : <span className="bad-text">No answer</span>],
  },
  files: {
    label: "Files", icon: "file", kinds: ["file_create", "file_delete", "fs_change"],
    head: ["Time", "", "File", "Process"],
    row: (e) => [
      <FileAction action={e.kind === "file_create" ? "added" : e.kind === "file_delete" ? "removed" : e.data.action} />,
      <span title={e.data.path}><strong>{baseName(e.data.path)}</strong> <span className="muted">{folderOf(e.data.path)}</span></span>,
      e.kind === "fs_change" ? <span className="muted">folder watcher</span> : <Proc e={e} />],
  },
  registry: {
    label: "Registry", icon: "registry", kinds: ["reg_key", "reg_value"],
    head: ["Time", "", "Key", "Value", "Process"],
    row: (e) => [
      <span className="act edit" title={e.data.action}><Icon name={e.data.action?.startsWith("Delete") ? "deleted" : "edit"} size={13} /></span>,
      <span className="mono" title={e.data.key}>{shortKey(e.data.key)}</span>,
      <span className="mono" title={e.data.value || ""}>{e.data.value || "–"}</span>,
      <Proc e={e} />],
  },
  timeline: {
    label: "Timeline", icon: "clock", kinds: Object.keys(KINDS).filter((k) => k !== "metrics"),
    head: ["Time", "Event", "Process", "Details"],
    row: (e) => [<span className={`badge ${e.kind}`}>{KINDS[e.kind]}</span>, <Proc e={e} />,
      <span title={summary(e)}>{summary(e)}</span>],
  },
};

export default function ActivityTabs({ events, tab, onTab, owner, selectedNode, onClearSelection,
  detections, flags, nodes, onSelectProcess, monitoring }) {
  const [search, setSearch] = useState("");
  const eventsById = useMemo(() => new Map(events.map((e) => [e.id, e])), [events]);
  const counts = {};
  const byTab = {};
  for (const [name, t] of Object.entries(TABS)) {
    byTab[name] = events.filter(
      (e) => t.kinds.includes(e.kind) && (!selectedNode || owner.get(e.id) === selectedNode.key),
    );
    counts[name] = byTab[name].length;
  }
  const shownDetections = selectedNode
    ? detections.filter((d) => flags.procs.get(d.rule_id)?.has(selectedNode.key))
    : detections;
  const isDetections = tab === "detections";
  const current = TABS[tab] || TABS.timeline;
  const needle = search.trim().toLowerCase();
  const rows = (byTab[tab] || []).filter((e) => !needle || JSON.stringify([e.image, e.data]).toLowerCase().includes(needle));
  const shown = rows.slice(-LIMIT).reverse();

  return (
    <section className="activity">
      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={isDetections} className={isDetections ? "on" : ""}
          onClick={() => onTab("detections")}>
          <Icon name="alert" size={14} /> Detections
          <span className={`count ${shownDetections.some((d) => d.severity === "high") ? "high" : shownDetections.some((d) => d.severity === "medium") ? "medium" : ""}`}>
            {shownDetections.length}
          </span>
        </button>
        {Object.entries(TABS).map(([name, t]) => (
          <button key={name} role="tab" aria-selected={tab === name} className={tab === name ? "on" : ""}
            onClick={() => onTab(name)}>
            <Icon name={t.icon} size={14} /> {t.label} <span className="count">{counts[name]}</span>
          </button>
        ))}
        <span className="spacer" />
        {selectedNode && (
          <button className="filter-chip" onClick={onClearSelection} title="Show every process">
            Only {selectedNode.name} <Icon name="close" size={12} />
          </button>
        )}
        {!isDetections && <input className="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Filter…" />}
      </div>
      <div className="table-scroll">
        {isDetections ? (
          <Detections detections={shownDetections} eventsById={eventsById} procs={flags.procs} nodes={nodes}
            onSelectProcess={onSelectProcess} monitoring={monitoring}
            owner={owner} selectedKey={selectedNode?.key} />
        ) : shown.length ? (
          <table>
            <thead><tr>{current.head.map((h, i) => <th key={i}>{h}</th>)}</tr></thead>
            <tbody>
              {shown.map((e) => (
                <tr key={e.id}>
                  <td className="time">{clock(e.ts)}</td>
                  {current.row(e).map((cell, i) => <td key={i}>{cell}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="empty">Nothing here yet.</p>
        )}
        {!isDetections && rows.length > LIMIT && <p className="more">Newest {LIMIT} of {rows.length}.</p>}
      </div>
    </section>
  );
}
