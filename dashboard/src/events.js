// Helpers for event data. Everything here comes from the VM: show it as plain text only.

export const KINDS = {
  process_start: "Process start",
  process_end: "Process end",
  net_connect: "Connection",
  dns_query: "DNS query",
  file_create: "File created",
  file_delete: "File deleted",
  reg_key: "Registry key",
  reg_value: "Registry value",
  remote_thread: "Remote thread",
  fs_change: "Folder change",
  file_access: "File access",
  sample_start: "Sample started",
  sample_exit: "Sample ended",
  sample_error: "Sample error",
  metrics: "CPU / RAM",
};

// Which activity counter each event kind adds to, per process.
export const ACTIVITY = {
  net_connect: "net",
  dns_query: "dns",
  file_create: "file",
  file_delete: "file",
  reg_key: "reg",
  reg_value: "reg",
  remote_thread: "inject",
};

export function baseName(path) {
  if (!path) return "?";
  return path.split(/[\\/]/).pop() || path;
}

export function folderOf(path) {
  if (!path) return "";
  const cut = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
  return cut > 0 ? path.slice(0, cut) : "";
}

// "HKLM\SOFTWARE\...\CurrentVersion\Run\SandboxTest" → "…\CurrentVersion\Run\SandboxTest"
export function shortKey(key, parts = 3) {
  if (!key) return "";
  const pieces = key.split("\\");
  return pieces.length > parts + 1 ? `…\\${pieces.slice(-parts).join("\\")}` : key;
}

export function clock(ts) {
  const date = new Date(ts);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleTimeString([], { hour12: false });
}

export function summary(e) {
  const d = e.data || {};
  switch (e.kind) {
    case "process_start":
      return d.command_line || e.image || "";
    case "process_end":
      return e.image || "";
    case "net_connect":
      return `${d.protocol || ""} ${d.dst_host || d.dst_ip || "?"}:${d.dst_port ?? "?"}`.trim();
    case "dns_query":
      return `${d.query || "?"}${d.results ? ` → ${d.results}` : ""}`;
    case "file_create":
    case "file_delete":
      return d.path || "";
    case "reg_key":
    case "reg_value":
      return `${d.action || ""} ${d.key || ""}${d.value ? ` = ${d.value}` : ""}`.trim();
    case "remote_thread":
      return `into ${baseName(d.target_image)} (PID ${d.target_pid ?? "?"})`;
    case "fs_change":
      return d.action === "renamed" ? `${d.old_path} → ${baseName(d.path)}` : `${d.action} ${d.path}`;
    case "file_access":
      return `${d.access} ${d.path}`;
    case "sample_start":
      return `in ${d.workdir}`;
    case "sample_exit":
      return `exit code ${d.exit_code}`;
    case "sample_error":
      return d.error || "";
    case "metrics":
      return `CPU ${d.cpu}% · RAM ${d.ram}%`;
    default:
      return "";
  }
}

// Builds the process tree and works out which process did each event.
// Sysmon gives each process a GUID and its parent's GUID; processes that were already
// running when the session began only have PIDs. Other events carry only a PID, so they
// belong to whichever process had that PID at the time.
export function buildTree(events) {
  const nodes = new Map();
  const byPid = new Map();
  const owner = new Map(); // event id → process key
  for (const e of events) {
    const d = e.data || {};
    if (e.kind === "process_start") {
      const key = d.guid || `pid-${e.pid}-${e.id}`;
      let parentKey = d.parent_guid && nodes.has(d.parent_guid) ? d.parent_guid : byPid.get(e.ppid)?.key;
      if (parentKey === key) parentKey = undefined;
      const node = {
        key, parentKey, pid: e.pid, ppid: e.ppid, image: e.image, name: d.name || baseName(e.image),
        commandLine: d.command_line, user: d.user, integrity: d.integrity, started: e.ts,
        isNew: !d.snapshot, ended: false, children: [],
        counts: { net: 0, dns: 0, file: 0, reg: 0, inject: 0 },
      };
      nodes.set(key, node);
      byPid.set(e.pid, node);
      owner.set(e.id, key);
    } else if (e.kind === "process_end") {
      const node = (d.guid && nodes.get(d.guid)) || byPid.get(e.pid);
      if (node) {
        node.ended = e.ts || true;
        owner.set(e.id, node.key);
      }
    } else if (ACTIVITY[e.kind] || e.kind === "file_access") {
      const node = byPid.get(e.pid);
      if (node) {
        if (ACTIVITY[e.kind]) node.counts[ACTIVITY[e.kind]] += 1;
        owner.set(e.id, node.key);
      }
    }
  }
  const roots = [];
  for (const node of nodes.values()) {
    const parent = node.parentKey && nodes.get(node.parentKey);
    (parent ? parent.children : roots).push(node);
  }
  return { roots, nodes, owner };
}

// Processes started during the session, plus their ancestors so they stay connected.
export function newWithAncestors(nodes, flagged = new Map()) {
  const keep = new Set();
  for (const node of nodes.values()) {
    if (!node.isNew && !flagged.has(node.key)) continue;
    for (let n = node; n && !keep.has(n.key); n = nodes.get(n.parentKey)) keep.add(n.key);
  }
  return keep;
}

// Picks an icon for a process from its file name.
export function processIcon(name = "") {
  const n = name.toLowerCase();
  if (/^(cmd|powershell|pwsh|wscript|cscript|mshta|conhost)\.exe$/.test(n)) return "terminal";
  if (/^(chrome|msedge|firefox|iexplore|opera|brave)\.exe$/.test(n)) return "globe";
  if (n === "explorer.exe") return "folder";
  if (/^sysmon/.test(n)) return "shield";
  if (/^python|pythonw/.test(n)) return "code";
  if (n === "system" || /^(svchost|services|wininit|smss|csrss|lsass|winlogon|dwm|fontdrvhost|registry)\.exe$/.test(n))
    return "gear";
  return "app";
}

export const SEVERITY = {
  high: { label: "High", icon: "alert" },
  medium: { label: "Medium", icon: "warn" },
  info: { label: "Info", icon: "warn" },
};

export const VERDICTS = {
  malicious: { label: "Malicious", icon: "alert", tone: "critical" },
  suspicious: { label: "Suspicious", icon: "warn", tone: "warning" },
  clean: { label: "No threats", icon: "check", tone: "good" },
  inconclusive: { label: "Not completed", icon: "warn", tone: "neutral" },
};

// "T1547.001" → the technique's page on attack.mitre.org
export function mitreUrl(id) {
  return /^T\d{4}(\.\d{3})?$/.test(id || "") ? `https://attack.mitre.org/techniques/${id.replace(".", "/")}/` : null;
}

// Which processes each detection's evidence belongs to, and the worst severity per process.
export function flagProcesses(detections, owner) {
  const worst = new Map(); // process key → "high" | "medium"
  const procs = new Map(); // rule id → Set of process keys
  for (const d of detections) {
    const keys = new Set();
    const flags = d.severity !== "info"; // information never marks a process
    for (const id of d.event_ids) {
      const key = owner.get(id);
      if (!key) continue;
      keys.add(key);
      if (flags && worst.get(key) !== "high") worst.set(key, d.severity);
    }
    procs.set(d.rule_id, keys);
  }
  return { worst, procs };
}
