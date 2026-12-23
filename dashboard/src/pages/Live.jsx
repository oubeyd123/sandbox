import { useEffect, useMemo, useState } from "react";
import ActivityTabs from "../components/ActivityTabs.jsx";
import Icon from "../components/Icon.jsx";
import MetricsChart from "../components/MetricsChart.jsx";
import ProcessDetails from "../components/ProcessDetails.jsx";
import ProcessGraph from "../components/ProcessGraph.jsx";
import { VERDICTS, buildTree, flagProcesses } from "../events.js";
import { useLive } from "../useLive.js";

const QUIET_SECONDS = 5;

function useAnalyses() {
  const [analyses, setAnalyses] = useState([]);
  useEffect(() => {
    let stopped = false;
    const load = async () => {
      try {
        const reply = await fetch("/api/analyses");
        if (reply.ok && !stopped) setAnalyses(await reply.json());
      } catch {
        // the backend is restarting; try again on the next tick
      }
    };
    load();
    const timer = setInterval(load, 3000);
    return () => {
      stopped = true;
      clearInterval(timer);
    };
  }, []);
  return analyses;
}

function useNow() {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

function Status({ analysis, connected, lastReceived, now }) {
  if (!connected) return <span className="status bad">● Backend offline</span>;
  if (!analysis) return null;
  if (["preparing", "waiting"].includes(analysis.status)) return <span className="status warn">▲ VM starting</span>;
  if (analysis.status === "failed") return <span className="status bad">■ Failed</span>;
  if (!["monitoring", "running"].includes(analysis.status)) return <span className="status muted">■ Ended</span>;
  const age = lastReceived ? Math.round((now - lastReceived) / 1000) : null;
  if (age == null || age > QUIET_SECONDS) {
    return <span className="status warn" title="The VM may be frozen or the agent stopped">▲ VM quiet {age ?? "?"} s</span>;
  }
  return <span className="status good">● Live</span>;
}

const serious = (detections) => detections.filter((d) => d.severity !== "info").length;

function Verdict({ analysis, detections, onClick }) {
  if (!analysis) return null;
  const v = VERDICTS[analysis.verdict] || VERDICTS.clean;
  const note = ["monitoring", "running"].includes(analysis.status) && analysis.verdict !== "malicious" ? " so far" : "";
  return (
    <button className={`verdict ${v.tone}`} onClick={onClick} title="Show the detections">
      <Icon name={v.icon} size={15} /> {v.label}{note}
      {serious(detections) > 0 && <span className="verdict-count">{serious(detections)}</span>}
    </button>
  );
}

// Raw events of one session, live or finished. No id in the address follows the newest session.
export default function Live({ id }) {
  const analyses = useAnalyses();
  const picked = id || "";
  const selectedId = picked || analyses[0]?.id || null;
  const { events, detections, analysis, connected } = useLive(selectedId);
  const now = useNow();
  const tree = useMemo(() => buildTree(events), [events]);
  const [selected, setSelected] = useState(null);
  const [tab, setTab] = useState("detections");
  const flags = useMemo(() => flagProcesses(detections, tree.owner), [detections, tree]);
  useEffect(() => setSelected(null), [selectedId]);

  const node = selected ? tree.nodes.get(selected) : null;
  const lastReceived = events.length ? Date.parse(events[events.length - 1].received_at) : null;
  const total = (kinds) => events.reduce((n, e) => n + (kinds.includes(e.kind) ? 1 : 0), 0);
  const newCount = [...tree.nodes.values()].filter((n) => n.isNew).length;
  const stats = [
    ["timeline", "app", newCount, "new processes"],
    ["connections", "network", total(["net_connect"]), "connections"],
    ["dns", "dns", total(["dns_query"]), "DNS queries"],
    ["files", "file", total(["file_create", "file_delete", "fs_change"]), "file changes"],
    ["registry", "registry", total(["reg_key", "reg_value"]), "registry changes"],
  ];

  return (
    <div className="live">
      <div className="live-bar">
        <select value={picked} onChange={(e) => { location.hash = e.target.value ? `/live/${e.target.value}` : "/live"; }} aria-label="Session">
          <option value="">Newest session</option>
          {analyses.map((a) => (
            <option key={a.id} value={a.id}>#{a.id} · {a.file_name} · {a.status}</option>
          ))}
        </select>
        <Verdict analysis={analysis} detections={detections} onClick={() => setTab("detections")} />
        <Status analysis={analysis} connected={connected} lastReceived={lastReceived} now={now} />
        <span className="spacer" />
        {stats.map(([name, icon, count, label]) => (
          <button key={name} className="stat" title={label} onClick={() => { setSelected(null); setTab(name); }}>
            <Icon name={icon} size={15} /> <strong>{count}</strong>
          </button>
        ))}
      </div>

      {!analyses.length ? (
        <div className="waiting">
          <Icon name="clock" size={32} />
          <p>Waiting for the VM. Start it and log in; the agent connects by itself.</p>
        </div>
      ) : (
        <main className="layout">
          <section className="card graph-card">
            <ProcessGraph tree={tree} selected={selected} onSelect={setSelected} flagged={flags.worst} />
          </section>
          <aside className="side">
            <section className="card">
              <ProcessDetails node={node} parent={node && tree.nodes.get(node.parentKey)}
                onTab={setTab} onClose={() => setSelected(null)}
                detections={node ? detections.filter((d) => flags.procs.get(d.rule_id)?.has(node.key)) : []} />
            </section>
            <section className="card">
              <h2>CPU / RAM</h2>
              <MetricsChart events={events} />
            </section>
          </aside>
          <section className="card activity-card">
            <ActivityTabs events={events} tab={tab} onTab={setTab} owner={tree.owner}
              selectedNode={node} onClearSelection={() => setSelected(null)}
              detections={detections} flags={flags} nodes={tree.nodes} onSelectProcess={setSelected}
              monitoring={["monitoring", "running", "waiting", "preparing"].includes(analysis?.status)} />
          </section>
        </main>
      )}
    </div>
  );
}
