import { useEffect, useMemo, useState } from "react";
import { fileSize, useApi } from "../api.js";
import FileAction from "../components/FileAction.jsx";
import Icon from "../components/Icon.jsx";
import ProcessGraph from "../components/ProcessGraph.jsx";
import VerdictBadge from "../components/VerdictBadge.jsx";
import { SEVERITY, baseName, clock, folderOf, mitreUrl } from "../events.js";

const LIMIT = 500; // rows shown per table; the downloads have everything

// The report's flat list of processes → the nodes the graph draws.
function graphOf(report) {
  const nodes = new Map();
  const byPid = new Map();
  const roots = [];
  const path = [];
  for (const p of report.process_tree) {
    const parent = p.depth ? path[p.depth - 1] : null;
    const node = {
      key: p.guid, parentKey: parent?.key, pid: p.pid, ppid: p.ppid, image: p.image, name: p.name,
      commandLine: p.command_line, started: p.started, ended: p.ended, isNew: true, children: [],
      counts: { net: 0, dns: 0, file: 0, reg: 0, inject: 0 },
    };
    path[p.depth] = node;
    nodes.set(node.key, node);
    byPid.set(p.pid, node);
    (parent ? parent.children : roots).push(node);
  }
  for (const c of report.test_folder.changes) {
    if (c.attribution === "sample" && nodes.has(c.process)) nodes.get(c.process).counts.file += 1;
  }
  for (const n of report.network.sample) {
    const node = byPid.get(n.pid);
    if (node) node.counts[n.type === "dns" ? "dns" : "net"] += 1;
  }
  const flagged = new Map();
  for (const f of report.findings) {
    if (f.severity === "info") continue;
    for (const pid of f.pids) {
      const key = byPid.get(pid)?.key;
      if (key && flagged.get(key) !== "high") flagged.set(key, f.severity);
    }
  }
  return { tree: { nodes, roots }, flagged };
}

function Table({ head, rows, empty }) {
  if (!rows.length) return <p className="empty">{empty}</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr>{head.map((h, i) => <th key={i}>{h}</th>)}</tr></thead>
        <tbody>{rows.slice(0, LIMIT).map((row, i) => <tr key={i}>{row.map((cell, j) => <td key={j}>{cell}</td>)}</tr>)}</tbody>
      </table>
      {rows.length > LIMIT && <p className="more">First {LIMIT} of {rows.length}. The downloaded report has more.</p>}
    </div>
  );
}

const Proc = ({ name, pid }) => <span>{name} <span className="muted">{pid}</span></span>;
const Ref = ({ id }) => <span className="mono muted">#{id}</span>;
const WHO = { sample: ["chip accent", "This program"], outside: ["chip warn", "Another process"], unknown: ["chip", "Unknown"] };

function Summary({ report }) {
  const { tree, flagged } = useMemo(() => graphOf(report), [report]);
  const [selected, setSelected] = useState(null);
  const node = tree.nodes.get(selected);
  return (
    <>
      <section className="card block">
        <h3>What was found</h3>
        {report.findings.length ? (
          <ul className="findings">
            {report.findings.map((f) => (
              <li key={f.rule}>
                <span className={`sev ${f.severity}`}><Icon name={SEVERITY[f.severity].icon} size={14} /> {SEVERITY[f.severity].label}</span>
                <div>
                  <strong>{f.title}</strong>{" "}
                  {f.mitre && <a className="mitre" href={mitreUrl(f.mitre)} target="_blank" rel="noopener noreferrer">{f.mitre}</a>}
                  <p>{f.why}</p>
                  <p className="muted small">
                    {f.processes.join(", ") || "This program"} · events {f.event_ids.slice(0, 6).map((e) => `#${e}`).join(", ")}
                    {f.event_ids.length > 6 && ` and ${f.event_ids.length - 6} more`}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        ) : <p className="empty">{report.process_tree.length ? "Nothing suspicious was seen from this program." : "The program did not run, so nothing can be said about it."}</p>}
      </section>
      <section className="card block">
        <h3>Process tree</h3>
        {report.process_tree.length ? (
          <>
            <div className="result-graph"><ProcessGraph tree={tree} selected={selected} onSelect={setSelected} flagged={flagged} simple /></div>
            {node && <p className="mono node-line">{node.commandLine || node.image}</p>}
          </>
        ) : <p className="empty">The program was not seen starting.</p>}
      </section>
      <details className="card block why-list">
        <summary>Full reasoning for the verdict</summary>
        <ul>{report.reasons.map((line, i) => <li key={i}>{line}</li>)}</ul>
      </details>
    </>
  );
}

function Files({ report }) {
  const folder = report.test_folder;
  const count = folder.counts_by_attribution;
  const inside = (path) => (path || "").slice((folder.path || "").length).replace(/^\\/, "");
  return (
    <section className="card block">
      <h3>Changes in {folder.path}</h3>
      <p className="muted">{folder.files_before} files before the scan. Changes: {count.sample} by this program, {count.outside} by
        other processes, {count.unknown} unknown.</p>
      <Table head={["Event", "Time", "", "File", "Process", "Done by"]} empty="No file of the test folder changed."
        rows={folder.changes.map((c) => [
          <Ref id={c.event_id} />, clock(c.ts), <FileAction action={c.action} />,
          <span title={c.path}>
            {c.old_path ? <>{inside(c.old_path)} <span className="muted">→</span> <strong>{baseName(c.path)}</strong></>
              : <><strong>{baseName(c.path)}</strong> <span className="muted">{inside(folderOf(c.path))}</span></>}
          </span>,
          c.pid == null ? "–" : <Proc name={baseName(c.image)} pid={c.pid} />,
          <span className={WHO[c.attribution][0]}>{WHO[c.attribution][1]}</span>,
        ])} />
    </section>
  );
}

function Network({ report }) {
  const { sample, others, fake_internet: fake } = report.network;
  return (
    <>
      {report.analysis.fake_net && (
        <section className="card block">
          <h3>Requests answered by the fake internet</h3>
          <Table head={["Event", "Time", "Type", "Target", "Sent", "Got", "Process"]}
            empty="This program sent no request to the fake internet."
            rows={fake.requests.map((q) => [
              <Ref id={q.event_id} />, clock(q.ts), q.type.toUpperCase(),
              <strong className="mono" title={q.excerpt || ""}>{q.target}</strong>, q.sent, q.got,
              <Proc name={q.process} pid={q.pid} />,
            ])} />
          <p className="muted small note">
            {fake.dns_answered} domain lookups answered. Hover a target to see the start of what was sent.
            {Object.keys(fake.other_requests).length > 0 &&
              ` Other programs: ${Object.entries(fake.other_requests).map(([n, c]) => `${n} ${c}`).join(", ")}.`}
          </p>
        </section>
      )}
      <section className="card block">
        <h3>By this program</h3>
        <Table head={["Event", "Time", "Type", "Destination", "Result", "Process"]}
          empty="No domain lookup or connection was recorded."
          rows={sample.map((n) => [
            <Ref id={n.event_id} />, clock(n.ts), n.type === "dns" ? "DNS query" : "Connection",
            <strong className="mono">{n.target}</strong>,
            n.type === "dns" ? n.answer || <span className="bad-text">No answer</span> : `${(n.protocol || "").toUpperCase()} ${n.host || ""}`,
            <Proc name={n.process} pid={n.pid} />,
          ])} />
        <p className="muted small note">
          {report.analysis.fake_net
            ? "Lookups are answered by the fake internet. A connection to an address written into the program (no lookup) is recorded here, but its content is not."
            : "The fake internet was off, so lookups get no answer, and a connection that cannot leave the VM may not be recorded."}
        </p>
      </section>
      <section className="card block">
        <h3>By Windows and other programs</h3>
        <p className="muted">Not caused by this program, so not counted in the verdict.</p>
        <Table head={["Process", "DNS queries", "Connections", "Destinations"]} empty="No other network activity."
          rows={others.map((o) => [
            <Proc name={baseName(o.image)} pid={o.pid} />, o.dns, o.connections,
            <span className="mono" title={o.targets.join(", ")}>{o.targets.join(", ")}</span>])} />
      </section>
    </>
  );
}

function Timeline({ report }) {
  return (
    <section className="card block">
      <h3>What this program did, in order</h3>
      <Table head={["Event", "Time", "Process", "What"]} empty="No event was tied to this program."
        rows={report.timeline.map((e) => [<span className="mono muted">{e.ref}</span>, clock(e.ts),
          <Proc name={e.process} pid={e.pid} />, <span title={e.what}>{e.what}</span>])} />
    </section>
  );
}

const STEP_LABELS = {
  sample_received: "Program received", vm_before_state: "VM before the reset", snapshot_restored_before: "Clean snapshot restored",
  vm_started: "VM started", agent_connected: "Windows ready", sample_started: "Program started",
  collection_ended: "Observation ended", vm_after_state: "VM after the scan", snapshot_restored_after: "Clean snapshot restored again",
  vm_before_skipped: "VM reset skipped", vm_after_skipped: "VM reset skipped", failed: "Scan failed",
  reset_after_failed: "The reset after the scan failed",
};

function Reset({ report }) {
  const proof = report.reset_proof;
  const detail = (d) => d.error || (d.current_snapshot && `${d.current_snapshot} (${d.current_snapshot_uuid})`)
    || (d.pid && `PID ${d.pid}`) || d.reason || "";
  const previous = <a href={`#/result/${proof.previous_analysis}`}>scan {proof.previous_analysis}</a>;
  return (
    <section className="card block">
      <h3>Proof that the VM started clean</h3>
      {proof.same_folder_as_previous === true && (
        <p className="proof-ok"><Icon name="check" /> The test folder was identical to the start of {previous}.</p>
      )}
      {proof.same_folder_as_previous === false && (
        <p className="notice bad"><Icon name="alert" /> <span>The test folder was different from the start of {previous}.</span></p>
      )}
      <Table head={["Time", "Step", "Details"]} empty="No steps were recorded."
        rows={proof.steps.map((s) => [clock(s.ts), STEP_LABELS[s.step] || s.step, <span className="mono" title={JSON.stringify(s.detail)}>{detail(s.detail)}</span>])} />
      <p className="mono muted small note">Test folder hash {report.test_folder.baseline_sha256 || "–"}</p>
    </section>
  );
}

const TABS = [
  ["summary", "Summary", Summary, () => null],
  ["files", "Files", Files, (r) => r.test_folder.changes.length],
  ["network", "Network", Network, (r) => r.network.sample.length + r.network.fake_internet.requests.length],
  ["timeline", "Timeline", Timeline, (r) => r.timeline.length],
  ["reset", "VM reset", Reset, () => null],
];

export default function Result({ id }) {
  const { data: report, error } = useApi(`/api/analyses/${id}/report`);
  const [tab, setTab] = useState("summary");
  const a = report?.analysis;
  const active = a && ["preparing", "waiting", "running"].includes(a.status);
  useEffect(() => {
    if (active) location.replace(`#/scan/${id}`);
  }, [active, id]);
  if (!report || active) return <main className="page"><p className="empty">{error || "Loading the report…"}</p></main>;

  const run = report.run;
  const Tab = TABS.find((t) => t[0] === tab)[2];
  const still = (run.running_at_end || []).map((p) => `${p.name} (${p.pid})`).join(", ");
  return (
    <main className="page">
      <section className="card hero">
        <div className="hero-main">
          <VerdictBadge scan={{ ...a, verdict: report.verdict }} big />
          <h2>{a.file_name}</h2>
          <p className="muted">
            Scan {a.id} · {new Date(a.created_at).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })} · {fileSize(a.size)}
            {a.end_reason === "finished" && ` · ended by itself after ${run.elapsed_s} s`}
            {` · ran as ${run.rights || (a.as_admin ? "administrator" : "normal user")}`}
            {` · fake internet ${a.fake_net ? "on" : "off"}`}
          </p>
          <p className="mono muted small sha">SHA-256 {a.sha256}</p>
        </div>
        <div className="hero-actions">
          <a className="button primary" href="#/"><Icon name="upload" size={15} /> Scan another</a>
          <a className="button" href={`/api/analyses/${id}/report.md`}><Icon name="download" size={15} /> Report</a>
          <a className="button" href={`/api/analyses/${id}/report.json`}><Icon name="download" size={15} /> JSON</a>
          <a className="button" href={`#/live/${id}`}><Icon name="live" size={15} /> Raw events</a>
        </div>
      </section>
      {a.end_reason === "timeout" && (
        <p className="notice"><Icon name="clock" /> Stopped by the {a.timeout_s} s time limit while still running: {still}. What it does later was not seen.</p>
      )}
      {a.status === "failed" && <p className="notice bad"><Icon name="alert" /> {a.error}</p>}
      {report.outside_activity.length > 0 && (
        <p className="notice info">
          <Icon name="warn" /> Another process, not started by this program, also changed test files. It does not count in the verdict.
          <button className="link" onClick={() => setTab("files")}>See the files</button>
        </p>
      )}

      <div className="tabs result-tabs" role="tablist">
        {TABS.map(([name, label, , count]) => (
          <button key={name} role="tab" aria-selected={tab === name} className={tab === name ? "on" : ""} onClick={() => setTab(name)}>
            {label} {count(report) != null && <span className="count">{count(report)}</span>}
          </button>
        ))}
      </div>
      <Tab report={report} />
    </main>
  );
}
