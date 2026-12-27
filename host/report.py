"""The analysis report: report.json (complete), report.html and report.md (to read).

Built only from what is stored in the database, so it can be rebuilt at any time and comes
out the same:

    .venv\\Scripts\\python report.py 12

Every statement points to event ids: "#123" is the event's id in the sandbox database, and
"Sysmon 4567" or "Security 890" is the record id of the Windows event it came from.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import config
import report_html
import threat
import rules
import story
from db import Database

VERDICT_TEXT = {"malicious": "MALICIOUS", "suspicious": "SUSPICIOUS", "clean": "NO THREAT DETECTED",
                "inconclusive": "INCONCLUSIVE (not everything could be seen)"}
SOURCE = {"file_access": "Security", "fs_change": "watcher", "baseline_file": "agent",
          "sample_start": "agent", "sample_exit": "agent", "sample_error": "agent",
          "fake_dns": "fake internet", "fake_http": "fake internet", "fake_tls": "fake internet",
          "fake_tcp": "fake internet"}
# End reasons other than "finished": nobody saw what the program would have done next.
CUT_SHORT = {"timeout", "stopped", "run_limit", "vm_stopped", "host_error", "failed"}
SHORT_REASON = {"timeout": "time limit reached", "stopped": "stopped by the user",
                "run_limit": "limit for the whole run reached", "vm_stopped": "the VM switched off",
                "host_error": "problem on this PC"}
TIMELINE_LIMIT = 2000  # rows in report.md; report.json has them all


SHA256 = re.compile(r"[0-9a-f]{64}", re.I)
# Sensor events that say something about the sample, not that events are missing.
NOT_A_GAP = {"agent_accessed", "fake_internet_limit"}
KVM_LIMITS = [
    "The Windows image is unofficial: the Ankh Tech build of Windows 10 Pro 22H2, 19045.6456. It was not checked "
    "against Microsoft's own and may behave differently.",
    "This VM has no network, so whatever a program does online was not seen."]
PARENT_LIMIT = ("Sysmon reports the parent that a new process declares. A program that fakes its parent is not "
                "detected, so its child can appear outside the sample's tree.")


def without_network(analysis):
    """True for a KVM run without a network card. There, a failed lookup is normal and hides nothing."""
    return analysis.get("vm") == "kvm" and not analysis.get("fake_net", 1)


def stated_limits(analysis):
    """What holds for every run on this VM, whatever the sample did."""
    return (KVM_LIMITS if analysis.get("vm") == "kvm" else []) + [PARENT_LIMIT]


def collection_gaps(engine, analysis):
    """Why events may be missing, one sentence each. With any, no process can be called Unrelated."""
    detail = analysis.get("end_detail") or {}
    if isinstance(detail, str):
        detail = json.loads(detail)
    gaps = list(detail.get("monitoring_problems") or [])
    gaps += [text for text, e in zip(engine.sensor_problems(), engine.sensor_events)
             if e["data"].get("what") not in NOT_A_GAP]
    if detail.get("events_missing"):
        gaps.append("the last events did not arrive before the observation ended")
    lost = [f"#{c['id']}" for c in engine.changes if c["data"].get("action") in ("overflow", "watcher_error")]
    if lost:
        gaps.append(f"some changes in the test folder were lost ({', '.join(lost[:5])})")
    if detail.get("forced_off") or analysis.get("end_reason") in ("run_limit", "vm_stopped", "host_error"):
        gaps.append("the run was cut off, so its last events may be missing")
    return gaps


def versions(analysis, steps):
    """What ran, as recorded during the run. Nothing is read from the PC as it is now."""
    stored = json.loads(analysis.get("versions") or "{}")
    step = {}
    for s in steps:
        step.setdefault(s["step"], s["detail"])
    base = step.get("snapshot_restored_before") or step.get("vm_before_state") or {}
    agent = step.get("agent_connected") or {}
    uid = base.get("current_snapshot_uuid")
    is_hash = bool(SHA256.fullmatch(str(uid or "")))
    return {"tool": stored.get("tool"), "rules": stored.get("rules"), "agent": agent.get("agent"),
            "windows": agent.get("windows"), "computer": agent.get("computer"),
            "vm": base.get("vm"), "hypervisor": base.get("hypervisor"),
            "base_image": base.get("current_snapshot"), "base_sha256": uid if is_hash else None,
            "snapshot_id": None if is_hash else uid,
            # What was written down when the base disk was sealed.
            **{key: base.get(key) for key in ("base_windows_build", "base_variant", "base_defender",
                                              "base_sealed_at", "base_tools")}}


VERSION_LABELS = [("tool", "Fennec"), ("rules", "Detection rules"), ("agent", "Agent in the VM"),
                  ("windows", "Windows build"), ("computer", "Computer name in the VM"), ("vm", "VM"),
                  ("hypervisor", "Hypervisor"), ("base_image", "Base image"), ("base_sha256", "Base image SHA-256"),
                  ("snapshot_id", "Snapshot ID"), ("base_windows_build", "Windows build of the base image"),
                  ("base_variant", "Variant of the Windows image"), ("base_defender", "Microsoft Defender"),
                  ("base_sealed_at", "Base image sealed (UTC)"), ("base_tools", "Tools in the base image")]
OPTIONAL_VERSIONS = {"snapshot_id", "base_windows_build", "base_variant", "base_defender", "base_sealed_at", "base_tools"}


def version_rows(r):
    """(label, value) for every version; what was not recorded says so."""
    rows = []
    for key, label in VERSION_LABELS:
        value = r["versions"].get(key)
        if isinstance(value, dict):
            value = ", ".join(f"{k} {v}" for k, v in sorted(value.items()))
        if value or key not in OPTIONAL_VERSIONS:
            rows.append((label, value or "not recorded"))
    return rows


class Actors:
    """Names the process behind an event, and its relationship to the sample at that event."""

    def __init__(self, engine, gaps):
        self.engine, self.gap = engine, bool(gaps)
        self.changes = {c["event_id"]: c for c in engine.folder_changes()}

    def process(self, event_id):
        change = self.changes.get(event_id)
        return self.engine.procs.get(change["process"] if change else self.engine.owner.get(event_id))

    def of(self, event_id, of_agent=False):
        """of_agent: an event the agent wrote about the sample's first process."""
        change = self.changes.get(event_id)
        proc = self.process(event_id)
        # A folder change is judged at the audit event that names its process.
        at = change["evidence_id"] if change else event_id
        if of_agent:
            proc = self.engine.procs.get(self.engine.root)
        name, why, link = self.engine.relation(proc, at, self.gap)
        return {"name": proc["name"] if proc else rules.base_name(change["image"]) if change and change["image"] else None,
                "pid": proc["pid"] if proc else change["pid"] if change else None,
                "guid": proc["guid"] if proc else None, "start_event": proc["start_id"] if proc else None,
                "relationship": name, "why": why, "link_event": link}

    def chain(self, event_id):
        proc = self.process(event_id)
        return self.engine.chain(proc, self.gap) if proc else []


def actor_text(actor):
    """'x.exe PID 110 (start #12), Linked by #9': the same words in every report."""
    if actor["pid"] is None:
        return "process not known, Unknown"
    start = f"start #{actor['start_event']}" if actor["start_event"] else "start not recorded"
    link = f" by #{actor['link_event']}" if actor["link_event"] else ""
    return f"{actor['name']} PID {actor['pid']} ({start}), {actor['relationship']}{link}"


def chain_text(chain):
    """'b.exe PID 110 (#12) ← child of a.exe PID 100 (#10)', up to the sample when it is known."""
    parts = []
    for i, step in enumerate(chain):
        text = f"{step['name']} PID {step['pid']} (start #{step['start_event']}, {step['relationship']})"
        parts.append(text)
        if i < len(chain) - 1:
            parts.append(" ← child of " if step["how"] == "child" else f" ← {step['how']}, by ")
        elif step["how"] and step["how"] != "child":
            parts.append(f" ← {step['how']}")
    return "".join(parts)


def monitoring_problems(engine, analysis):
    """Why the observation may have missed things: sensors stopped, logs cleared, agent silent."""
    detail = analysis.get("end_detail") or {}
    if isinstance(detail, str):
        detail = json.loads(detail)
    return list(detail.get("monitoring_problems") or []) + engine.sensor_problems()


def blind_spots(engine, analysis):
    """What the analysis could not see. Each one keeps a run from being called clean."""
    detail = analysis.get("end_detail") or {}
    if isinstance(detail, str):
        detail = json.loads(detail)
    late = ["the last events did not arrive before the observation ended"] if detail.get("events_missing") else []
    return late + not_started(detail) + engine.blind_spots(analysis)


# Windows' own exit codes for a program it could not load: none of the program's code ran.
LOAD_ERRORS = {0xC0000142: "a DLL failed to start", 0xC0000135: "a DLL is missing",
               0xC0000139: "a function is missing in a DLL", 0xC000007B: "a file is not a valid program",
               0xC0000138: "a function number is missing in a DLL"}


def not_started(detail):
    code = detail.get("root_exit_code")
    why = LOAD_ERRORS.get(code & 0xFFFFFFFF) if isinstance(code, int) else None
    return [f"Windows could not start the program (0x{code & 0xFFFFFFFF:08X}: {why}), so it did nothing"] if why else []


def run_seconds(engine):
    """Seconds from the sample's start to the end of its last process, by the VM's clock, or None.

    More exact than the PC's own timing, which starts when the news of the start arrives.
    """
    start = rules.when(engine.sample_event) if engine.sample_event else None
    ends = [rules.when({"ts": p["ended"]}) if isinstance(p["ended"], str) else None for p in engine.tree()]
    if not start or not ends or None in ends:
        return None
    return max(0.0, round((max(ends) - start).total_seconds(), 1))


def limits(verdict, analysis, end_detail, engine):
    """What to know before trusting this result, as plain sentences for the result page."""
    lines = []
    if analysis.get("end_reason") == "timeout":
        lines.append(f"The {analysis.get('timeout_s')} s time limit stopped it while it was still running. "
                     "What it does later was not seen.")
    elif analysis.get("status") != "failed" and analysis.get("end_reason") in CUT_SHORT:
        lines.append(cut_short_text(analysis["end_reason"], end_detail) + " What it does later was not seen.")
    full = {**analysis, "end_detail": end_detail}
    spots = monitoring_problems(engine, full) + blind_spots(engine, full)
    lines += [spot[:1].upper() + spot[1:] + "." for spot in spots]
    if engine.vm_checks and verdict == "inconclusive":
        lines.append("It checked if it runs in a virtual machine and then did nothing special. It may be hiding "
                     "what it does on a real PC.")
    if without_network(analysis):
        lines.append("This VM has no network, so a program that needs the internet may have stopped early.")
    elif not analysis.get("fake_net", 1):
        lines.append("The fake internet was off, so a program that needs the internet may have stopped early.")
    return lines


def cut_short_text(reason, detail):
    """Why the observation ended early, for every reason but the time limit."""
    after = f"{detail.get('elapsed_s')} s after the program started"
    if reason == "stopped":
        text = (f"You cut the VM's power {after}, so the last events may be missing." if detail.get("forced_off")
                else f"You stopped the scan {after}.")
        late = detail.get("late_events")
        return text + (f" {late} event(s) arrived after that; they are kept but not counted." if late else "")
    if reason == "run_limit":
        return (f"The VM was switched off {after}, because the limit of {detail.get('run_limit_s')} s for the "
                "whole run passed.")
    if reason == "vm_stopped":
        return f"The VM switched off or crashed {after}."
    return f"{detail.get('cause') or 'A problem on this PC'}, so the scan was ended {after}."


def final_verdict(engine, analysis):
    """The rules' verdict, except that a run that was cut short or disturbed never counts as clean."""
    verdict = engine.verdict()
    failed = analysis.get("end_reason") in CUT_SHORT or analysis.get("status") == "failed"
    disturbed = bool(monitoring_problems(engine, analysis))
    # It looked for a VM and then did nothing we could see: maybe because it found one.
    evasive = bool(engine.vm_checks)
    blind = bool(blind_spots(engine, analysis))
    return "inconclusive" if (failed or disturbed or evasive or blind) and verdict == "clean" else verdict


def network_activity(engine, events):
    """DNS queries and connections: each one of the sample's tree, and the rest per process."""
    mine, others = [], {}
    for e in events:
        if e["kind"] not in ("dns_query", "net_connect"):
            continue
        d = e["data"]
        dns = e["kind"] == "dns_query"
        target = d.get("query") if dns else f"{d.get('dst_ip')}:{d.get('dst_port')}"
        if engine.in_tree.get(e["id"]):
            mine.append({"event_id": e["id"], "ts": e["ts"], "type": "dns" if dns else "connection",
                         "process": rules.base_name(e["image"]), "pid": e["pid"], "target": target,
                         "protocol": None if dns else d.get("protocol"),
                         "host": None if dns else d.get("dst_host") or None,
                         "answer": (d.get("results") or None) if dns else None})
            continue
        row = others.setdefault((e["pid"], e["image"]), {
            "pid": e["pid"], "image": e["image"], "dns": 0, "connections": 0, "targets": [], "event_ids": []})
        row["dns" if dns else "connections"] += 1
        if target not in row["targets"] and len(row["targets"]) < 10:
            row["targets"].append(target)
        if len(row["event_ids"]) < 10:
            row["event_ids"].append(e["id"])
    requests, other_requests, lookups = [], {}, 0
    for item in engine.requests():
        e, proc = item["event"], item["process"]
        if e["kind"] == "fake_dns":
            lookups += 1
            continue
        if not item["in_tree"]:
            name = proc["name"] if proc else "not known"
            other_requests[name] = other_requests.get(name, 0) + 1
            continue
        requests.append({"event_id": e["id"], "ts": e["ts"], "process": proc["name"], "pid": proc["pid"],
                         **request_summary(e)})
    return {"sample": mine, "others": sorted(others.values(), key=lambda r: -(r["dns"] + r["connections"])),
            "fake_internet": {"requests": requests, "other_requests": other_requests, "dns_answered": lookups}}


def request_summary(event):
    """What one fake-internet request was: type, target, what was sent, what it got back."""
    d = event["data"]
    match event["kind"]:
        case "fake_http":
            sent = f"{d.get('method')} {d.get('body_size') or 0} bytes"
            got = {"program": "a program (harmless stand-in)", "script": "a script (harmless stand-in)",
                   "connectivity check": "Windows' internet check", "page": "a web page"}.get(d.get("served"), "")
            return {"type": d.get("scheme") or "http", "target": f"{d.get('host')}{d.get('path')}", "sent": sent,
                    "got": got, "user_agent": d.get("user_agent"), "excerpt": d.get("body_excerpt")}
        case "fake_tls":
            return {"type": "tls", "target": d.get("sni") or f"port {d.get('port')}", "sent": "TLS hello",
                    "got": f"handshake {d.get('handshake')}", "user_agent": None, "excerpt": None}
        case _:
            return {"type": "tcp", "target": f"port {d.get('port')}", "sent": f"{d.get('size') or 0} bytes",
                    "got": "", "user_agent": None, "excerpt": d.get("excerpt")}


def event_ref(event):
    """'#123 (Sysmon 4567)': the sandbox id and the Windows record behind it."""
    record = (event.get("data") or {}).get("record_id")
    source = SOURCE.get(event["kind"], "Sysmon")
    return f"#{event['id']} ({source} {record})" if record else f"#{event['id']} ({source})"


def describe(event):
    d = event.get("data") or {}
    match event["kind"]:
        case "process_start":
            return f"started {rules.base_name(event['image'])} (PID {event['pid']}, parent PID {event['ppid']}): {d.get('command_line') or ''}"
        case "process_end":
            return f"{rules.base_name(event['image'])} (PID {event['pid']}) ended"
        case "file_create":
            return f"created {d.get('path')}"
        case "file_delete":
            return f"deleted {d.get('path')}"
        case "fs_change":
            if d.get("action") == "renamed":
                return f"renamed {d.get('old_path')} → {d.get('path')}"
            return f"{d.get('action')} {d.get('path')}"
        case "file_access":
            return f"{d.get('access')} access to {d.get('path')}"
        case "reg_key" | "reg_value":
            value = f" = {d['value']}" if d.get("value") else ""
            return f"{d.get('action')} {d.get('key')}{value}"
        case "net_connect":
            return f"{d.get('protocol')} connection to {d.get('dst_ip')}:{d.get('dst_port')}"
        case "dns_query":
            return f"DNS query {d.get('query')}"
        case "remote_thread":
            return f"thread created in {rules.base_name(d.get('target_image'))} (PID {d.get('target_pid')})"
        case "sample_start":
            return f"agent started the sample {event['image']} as PID {event['pid']} in {d.get('workdir')}"
        case "sample_exit":
            return f"sample PID {event['pid']} exited with code {d.get('exit_code')}"
        case "sample_error":
            return f"agent could not start the sample: {d.get('error')}"
        case "fake_dns":
            return f"fake internet answered the DNS query {d.get('query')} ({d.get('type')}) with {d.get('answer') or 'no address'}"
        case "fake_http" | "fake_tls" | "fake_tcp":
            s = request_summary(event)
            return f"fake internet: {s['type'].upper()} {s['target']}, sent {s['sent']}" + (f", got {s['got']}" if s["got"] else "")
    return event["kind"]


def baseline_digest(events):
    """One SHA-256 over the test folder's listing (path, size, hash) before the sample ran.

    The same value in two analyses shows that both started from the same folder contents,
    whatever the previous sample did to it.
    """
    lines = sorted(f"{e['data'].get('path', '').lower()}|{e['data'].get('size')}|{e['data'].get('sha256')}"
                   for e in events if e["kind"] == "baseline_file")
    return hashlib.sha256("\n".join(lines).encode()).hexdigest() if lines else None, len(lines)


def build(db, analysis_id):
    analysis = db.get_analysis(analysis_id)
    if not analysis:
        raise KeyError(f"No analysis {analysis_id}")
    events = db.get_events(analysis_id)
    by_id = {e["id"]: e for e in events}
    engine = rules.Engine(sample_mode=bool(analysis.get("sha256")))
    engine.test_folder = analysis.get("test_folder")
    engine.feed(rules.counted_events(analysis, events))
    verdict = final_verdict(engine, analysis)
    steps = db.get_steps(analysis_id)
    gaps = collection_gaps(engine, analysis)
    actors = Actors(engine, gaps)

    # The process tree, from the root down.
    tree = []

    def walk(key, depth):
        proc = engine.procs[key]
        relationship, why, link = engine.relation(proc, gap=bool(gaps))
        tree.append({"relationship": relationship, "why": why, "link_event": link,
                     "chain": engine.chain(proc, bool(gaps)), "depth": depth, "pid": proc["pid"], "ppid": proc["ppid"], "name": proc["name"],
                     "image": proc["image"], "command_line": proc["command_line"], "via": proc["via"],
                     "started": proc["started"], "start_event": proc["start_id"],
                     "ended": proc["ended"], "end_event": proc["end_id"], "guid": key})
        for child in proc["children"]:
            if engine.procs[child]["scope"]:
                walk(child, depth + 1)

    if engine.root:
        walk(engine.root, 0)
    # Joined without being a descendant (WMI, a task, a service, injection ...): each starts its own
    # branch, unless its real parent joined too, which then shows it below.
    for proc in engine.tree():
        parent = engine.procs.get(proc["parent"])
        if proc["key"] != engine.root and not (parent and parent["scope"]):
            walk(proc["key"], 0)

    changes = engine.folder_changes()
    for change in changes:
        change["actor"] = actors.of(change["event_id"])
    counted = {"sample": 0, "outside": 0, "unknown": 0}
    for change in changes:
        counted[change["attribution"]] += 1
    groups, outside_ids = rules.outside_activity(engine)
    outside = []
    for ((pid, image), action), count in sorted(groups.items(), key=lambda g: -g[1]):
        proc = actors.process(outside_ids[(pid, image)][0])
        actor = actors.of(outside_ids[(pid, image)][0])
        outside.append({"actor": actor, "chain": actors.chain(outside_ids[(pid, image)][0]),
                        "relationship": actor["relationship"],"pid": pid, "image": image, "action": action, "count": count,
                        "event_ids": outside_ids[(pid, image)][:20],
                        "parent_pid": proc["ppid"] if proc else None,
                        "link_to_sample": ("none: " if actor["relationship"] == "Unrelated" else "not known: ") + actor["why"]})

    findings = []
    for rule_id, ids in engine.matches.items():
        rule = rules.RULES[rule_id]
        procs = sorted({(engine.procs[engine.owner[i]]["name"], engine.procs[engine.owner[i]]["pid"])
                        for i in ids if i in engine.owner and engine.owner[i] in engine.procs},
                       key=lambda p: (p[1] or 0))
        findings.append({"rule": rule_id, "title": rule.title, "severity": rule.severity, "mitre": rule.mitre,
                         "why": rule.why, "event_ids": ids,
                         "evidence": [{"event_id": i, "actor": actors.of(i)} for i in ids if i in by_id],
                         "actors": distinct_actors(actors, [i for i in ids if i in by_id]),
                         "pids": [p for _, p in procs],
                         "events": [event_ref(by_id[i]) for i in ids if i in by_id],
                         "processes": [f"{n} (PID {p})" for n, p in procs]})
    findings.sort(key=lambda f: (rules.SEVERITY_ORDER[f["severity"]], list(rules.RULES).index(f["rule"])))

    tree_events = [e for e in events if e["kind"] != "metrics" and engine.in_tree.get(e["id"])]
    sample_events = [e for e in events if e["kind"] in ("sample_start", "sample_exit", "sample_error")]
    change_ids = {c["event_id"] for c in changes if c["attribution"] == "sample"}
    timeline = sorted(tree_events + sample_events + [by_id[i] for i in change_ids],
                      key=lambda e: (e["ts"] or "", e["id"]))
    digest, file_count = baseline_digest(events)
    previous = db.previous_analysis(analysis_id)
    previous_digest = baseline_digest(db.get_events(previous["id"]))[0] if previous else None
    end_detail = json.loads(analysis["end_detail"]) if analysis.get("end_detail") else {}
    if analysis.get("end_reason") == "finished" and (seconds := run_seconds(engine)) is not None:
        end_detail["elapsed_s"] = seconds
    if end_detail.get("stopped_after_event") is not None:
        end_detail["late_events"] = sum(e["kind"] != "metrics" and e["id"] > end_detail["stopped_after_event"]
                                        for e in events)

    network = network_activity(engine, events)
    for row in network["sample"] + network["fake_internet"]["requests"]:
        row["actor"] = actors.of(row["event_id"])
    for row in network["others"]:
        row["actor"] = actors.of(row["event_ids"][0])

    return {
        "analysis": {**{k: analysis.get(k) for k in ("id", "file_name", "sha256", "size", "status", "timeout_s",
                                                      "test_folder", "created_at", "started_at", "ended_at",
                                                      "end_reason", "error")},
                     "as_admin": bool(analysis.get("as_admin")), "fake_net": bool(analysis.get("fake_net", 1)),
                     "vm": analysis.get("vm"), "no_network": without_network(analysis)},
        "verdict": verdict,
        "threat": threat.rate(verdict, engine.matches),
        "reasons": reasons(verdict, findings, counted, outside, {**analysis, "fake_started": any(
            s["step"] == "fake_internet_started" for s in steps)}, end_detail, engine),
        "collection_gaps": gaps,
        "stated_limits": stated_limits(analysis),
        "versions": versions(analysis, steps),
        "story": story.build(verdict, analysis, engine, findings, tree, by_id, end_detail,
                             limits(verdict, analysis, end_detail, engine)),
        "run": {"end_reason": analysis.get("end_reason"), **end_detail,
                "rights": next((e["data"].get("rights") for e in events if e["kind"] == "sample_start"), None)},
        "findings": findings,
        "process_tree": tree,
        "test_folder": {"path": analysis.get("test_folder"), "files_before": file_count,
                        "baseline_sha256": digest, "changes": changes, "counts_by_attribution": counted},
        "outside_activity": outside,
        "network": network,
        "reset_proof": {"steps": steps,
                        "previous_analysis": previous["id"] if previous else None,
                        "previous_baseline_sha256": previous_digest,
                        "same_folder_as_previous": (digest == previous_digest) if previous_digest and digest else None},
        "timeline": [{"ref": event_ref(e), "id": e["id"], "ts": e["ts"], "kind": e["kind"], "pid": e["pid"],
                      "process": rules.base_name(e["image"]), "what": describe(e),
                      "actor": actors.of(e["id"], e["kind"] in ("sample_start", "sample_exit", "sample_error"))} for e in timeline],
        "event_count": len(events),
    }


def distinct_actors(actors, event_ids):
    """The processes behind these events, each once, with the way up to the sample."""
    found = {}
    for i in event_ids:
        actor = actors.of(i)
        if actor["pid"] is not None:
            found.setdefault((actor["guid"], actor["pid"], actor["start_event"], actor["relationship"]),
                             {**actor, "chain": actors.chain(i)})
    return list(found.values())


def reasons(verdict, findings, counted, outside, analysis, end_detail, engine):
    """The verdict's argument, one sentence per point, each with its evidence."""
    lines = []
    tree = engine.tree()
    if not engine.root:
        lines.append("The sample's process was never seen starting, so nothing could be attributed to it.")
    else:
        lines.append(f"The sample's tree has {len(tree)} process(es): "
                     + ", ".join(f"{p['name']} (PID {p['pid']})" for p in tree) + ".")
    serious = [f for f in findings if f["severity"] != rules.INFO]
    for f in serious:
        lines.append(f"{f['severity'].upper()}: {f['title']}"
                     + (f" ({f['mitre']})" if f["mitre"] else "") + f". {f['why']} "
                     f"By {'; '.join(actor_text(a) for a in f['actors']) or 'the sample'}; evidence {', '.join(f['events'][:8])}"
                     + (" …" if len(f["events"]) > 8 else "") + ".")
    together = rules.combination(engine.matches)
    if together and not any(f["severity"] == rules.HIGH for f in findings):
        lines.append(f"TOGETHER: no single finding proves malware, but {together}. So the verdict is malicious.")
    if not serious:
        lines.append("No high or medium rule matched any process of the sample's tree.")
    for f in findings:
        if f["severity"] == rules.INFO:
            lines.append(f"Information only, not counted: {f['title'].lower()} by "
                         f"{', '.join(f['processes']) or 'the sample'} ({', '.join(f['events'][:5])}).")
    for o in outside:
        lines.append(f"Not attributed to the sample: {o['count']} file(s) {o['action']} in the test folder by "
                     f"{rules.base_name(o['image'])} (PID {o['pid']}), a process outside the sample's tree. "
                     f"Relationship: {o['relationship']} ({o['actor']['why']}). Chain: {chain_text(o['chain'])}. Evidence #"
                     + ", #".join(str(i) for i in o["event_ids"][:8]) + ".")
    if outside and not serious and all(o["relationship"] == "Unrelated" for o in outside):
        lines.append("These changes are evidence against those processes, not against the sample, so they do not "
                     "change its verdict.")
    elif any(o["relationship"] == "Unknown" for o in outside):
        lines.append("With events missing or a parent not recorded, a link between those processes and the sample "
                     "cannot be ruled out: they are Unknown, not Unrelated.")
    if counted["unknown"]:
        lines.append(f"{counted['unknown']} change(s) in the test folder could not be tied to any process; "
                     "they are listed but not counted.")
    if analysis.get("end_reason") == "timeout":
        names = ", ".join(f"{p['name']} (PID {p['pid']})" for p in end_detail.get("running_at_end", []))
        lines.append(f"INCOMPLETE: the time limit of {end_detail.get('time_limit_s')} s ended the observation "
                     f"before the program ended (still running: {names or 'not known, the events stopped too early'}). Behaviour after that was not observed, so the verdict "
                     "covers the observed period only and cannot be \"no threat detected\".")
        if end_detail.get("events_missing"):
            lines.append("EVENTS MISSING: Windows was still recording faster than the agent could read when the "
                         "observation ended, so some late events are not in this report.")
    elif analysis.get("end_reason") == "finished":
        lines.append(f"COMPLETE: every process of the sample's tree ended after {end_detail.get('elapsed_s')} s, "
                     "before the time limit.")
    elif analysis.get("end_reason") == "failed":
        lines.append(f"FAILED: {analysis.get('error')}")
    elif analysis.get("end_reason") in CUT_SHORT:
        lines.append(f"INCOMPLETE: {analysis['error']}." if analysis.get("status") == "failed" else
                     f"INCOMPLETE: {cut_short_text(analysis['end_reason'], end_detail)}")
    problems = monitoring_problems(engine, {**analysis, "end_detail": end_detail})
    for problem in problems:
        lines.append(f"MONITORING DISTURBED: {problem}. Events after that may be missing.")
    if problems and verdict == "inconclusive":
        lines.append("So no rule matching is not proof of harmlessness: the verdict is inconclusive.")
    for spot in blind_spots(engine, {**analysis, "end_detail": end_detail}):
        lines.append(f"NOT SEEN: {spot}." + (" So the verdict is inconclusive, not clean."
                                             if verdict == "inconclusive" else ""))
    if engine.vm_checks:
        refs = ", ".join(f"#{i}" for i in engine.vm_checks[:8])
        if verdict == "inconclusive" and not problems and analysis.get("end_reason") != "failed":
            lines.append(f"EVASION SUSPECTED: the sample looked for a VM ({refs}) and then did nothing a rule "
                         "matched. It may have recognized the sandbox and hidden its behaviour, so the verdict is "
                         "inconclusive, not clean.")
        else:
            lines.append(f"The sample looked for a VM ({refs}).")
    fake_answers = sum(1 for e in engine.fake_events.values() if e["kind"] == "fake_dns")
    if analysis.get("fake_started") and engine.root and not fake_answers and analysis.get("end_reason") != "failed":
        lines.append("The fake internet answered no domain lookup at all. If the sample uses the network, check "
                     "that the VM's DNS points to this PC (host\\finish-snapshot.ps1, or fennec-kvm.sh network, sets it).")
    if without_network(analysis):
        lines.append("This VM has no network. A program that needs one may have stopped early; a lookup or "
                     "connection that failed is normal here and does not change the verdict.")
    elif not analysis.get("fake_net", 1):
        lines.append("The fake internet was off: the VM had no network, so a program that needs one may have "
                     "stopped early.")
    return lines


MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|!~&#])")


def md(text):
    """Text from the VM, made inert in Markdown: no link, image, HTML or table break.

    A crafted file name like ![x](\\\\server\\a.png) would otherwise make a Markdown viewer
    contact that server when the report is opened, which can leak the PC's sign-in hash.
    """
    text = " ".join(str("" if text is None else text).split())
    return MD_SPECIAL.sub(r"\\\1", text)


def code(text):
    """Text from the VM as inline code: shown as typed, never interpreted."""
    text = " ".join(str("" if text is None else text).split()).replace("`", "'").replace("|", "\\|")
    return f"`{text}`"


def markdown(r):
    a, out = r["analysis"], []
    add = out.append
    add(f"# Fennec report — analysis {a['id']}: {md(a['file_name'])}\n")
    add(f"**Verdict: {VERDICT_TEXT.get(r['verdict'], r['verdict'])}**"
        + (f" — observation incomplete ({SHORT_REASON[a['end_reason']]})" if a["end_reason"] in SHORT_REASON else "") + "\n")
    add(f"**Threat level: {md(threat.sentence(r['threat']))}**\n")
    told = r["story"]
    add(f"{md(told['headline'])} {md(told['advice'])}\n")
    if told["steps"]:
        add("## What happened\n")
        for step in told["steps"]:
            moment = "" if step["after_s"] is None else f"after {step['after_s']:g} s: "
            count = f" ({step['files']['touched']} of {step['files']['total']} files)" if step["files"] else ""
            add(f"- {moment}**{md(step['title'])}**{count}. {md(step['why'])}")
        add("")
    add("## Why\n")
    out += [f"- {md(line)}" for line in r["reasons"]]
    if r["collection_gaps"]:
        add("\n## Collection gaps\n")
        out += [f"- {md(gap)}" for gap in r["collection_gaps"]]
    add("\n## Limits of every run on this VM\n")
    out += [f"- {md(limit)}" for limit in r["stated_limits"]]
    add("\n## Sample\n")
    add("| | |\n|---|---|")
    add(f"| File | {code(a['file_name'])} |\n| SHA-256 | `{a['sha256']}` |\n| Size | {a['size']} bytes |")
    add(f"| Test folder | `{a['test_folder']}` |\n| Time limit | {a['timeout_s']} s |")
    run = r["run"]
    asked = "administrator" if a.get("as_admin") else "normal user"
    if run.get("rights") is None:
        rights = f"{asked} asked; the agent did not say (an older agent always ran samples as administrator)"
    elif run["rights"] != asked:
        rights = f"{md(run['rights'])} (asked: {asked})"
    elif asked == "normal user":
        rights = "normal user: Administrators group denied, no privileges, Medium integrity level"
    else:
        rights = "administrator, as asked"
    add(f"| Sample's rights in the VM | {rights} |")
    machine = next((s["detail"].get("hypervisor") for s in r["reset_proof"]["steps"] if s["detail"].get("hypervisor")), None)
    if machine:
        add(f"| Virtual machine | {md(machine)} |")
    fake = r["network"]["fake_internet"]
    if a.get("no_network"):
        add("| Network | none: this VM has no network |")
    elif a.get("fake_net", True):
        add(f"| Fake internet | on: {fake['dns_answered']} DNS answers, "
            f"{len(fake['requests'])} request(s) by the sample's tree, "
            f"{sum(fake['other_requests'].values())} by other programs |")
    else:
        add("| Fake internet | off: the VM had no network |")
    end = {"finished": f"program ended after {run.get('elapsed_s')} s (before the time limit)",
           "timeout": f"time limit reached after {run.get('elapsed_s')} s, program still running",
           "failed": "analysis failed",
           **{reason: f"{text}" + (f" after {run['elapsed_s']} s" if run.get("elapsed_s") is not None else "")
              for reason, text in SHORT_REASON.items() if reason != "timeout"}}.get(a["end_reason"], a["end_reason"] or a["status"])
    add(f"| End of observation | {end} |")
    if run.get("running_at_end"):
        add("| Still running at the end | " + ", ".join(
            f"{md(p['name'])} PID {p['pid']} (started #{p['start_event']})" for p in run["running_at_end"]) + " |")
    if run.get("root_exit_code") is not None:
        add(f"| Exit code of the sample's first process | {run['root_exit_code']} |")
    add(f"| Analysis times (UTC) | created {a['created_at']}, VM connected {a['started_at']}, ended {a['ended_at']} |")

    add("\n## Findings\n")
    if r["findings"]:
        add("| Severity | Rule | MITRE | Processes | Evidence |\n|---|---|---|---|---|")
        for f in r["findings"]:
            evidence = ", ".join(f["events"][:6]) + (f" … ({len(f['events'])})" if len(f["events"]) > 6 else "")
            add(f"| {f['severity']} | {f['title']} | {f['mitre'] or '–'} | {md('; '.join(actor_text(x) for x in f['actors'])) or '–'} | {evidence} |")
    else:
        add("None.")

    add("\n## Process tree of the sample\n")
    if r["process_tree"]:
        add("```text")
        for p in r["process_tree"]:
            state = f"ended #{p['end_event']}" if p["end_event"] else "STILL RUNNING at the end"
            via = "" if p["via"] in ("sample", "child") else f"  [{p['via']}]"
            relation = p["relationship"] + (f" by #{p['link_event']}" if p["link_event"] else "")
            name = " ".join(str(p["name"]).split()).replace("`", "'")  # inside a code block: only ``` could end it
            add(f"{'    ' * p['depth']}{name}  PID {p['pid']}  (parent {p['ppid']})  "
                f"started #{p['start_event']}, {state}  {relation}{via}")
        add("```")
    else:
        add("The sample's process was not seen.")

    tf = r["test_folder"]
    add(f"\n## Test folder `{tf['path']}`\n")
    add(f"{tf['files_before']} files before the run; listing hash `{tf['baseline_sha256']}`.")
    c = tf["counts_by_attribution"]
    add(f"{len(tf['changes'])} change(s): {c['sample']} by the sample's tree, {c['outside']} by other processes, "
        f"{c['unknown']} by an unidentified process.\n")
    if tf["changes"]:
        add("| Event | Time (UTC) | Change | Process | Attributed to | Relationship | Evidence |\n|---|---|---|---|---|---|---|")
        for ch in tf["changes"]:
            what = (f"renamed {code(ch['old_path'])} → {code(ch['path'])}" if ch["action"] == "renamed"
                    else f"{md(ch['action'])} {code(ch['path'])}")
            proc = f"{md(rules.base_name(ch['image']))} PID {ch['pid']}" if ch["pid"] is not None else "?"
            label = {"sample": "sample's tree", "outside": "**outside the tree**", "unknown": "unknown"}[ch["attribution"]]
            who = ch["actor"]
            relation = who["relationship"] + (f" by #{who['link_event']}" if who["link_event"] else "")
            add(f"| #{ch['event_id']} | {ch['ts']} | {what} | {proc} | {label} | {relation} | "
                f"{'#' + str(ch['evidence_id']) if ch['evidence_id'] else '–'} |")

    if r["outside_activity"]:
        add("\n## Activity in the VM not attributed to the sample\n")
        add("| Process | Parent PID | Action | Count | Relationship | Link to the sample | Chain of parents | Events |\n"
            "|---|---|---|---|---|---|---|---|")
        for o in r["outside_activity"]:
            add(f"| {md(rules.base_name(o['image']))} PID {o['pid']} | {o['parent_pid']} | {md(o['action'])} | {o['count']} | "
                f"{o['relationship']} | {md(o['link_to_sample'])} | {md(chain_text(o['chain']))} | " + ", ".join(f"#{i}" for i in o["event_ids"][:8]) + " |")

    net = r["network"]
    add("\n## Network\n")
    if net["sample"]:
        add("| Event | Time (UTC) | Process | Type | Target | Result |\n|---|---|---|---|---|---|")
        for n in net["sample"]:
            result = (n["answer"] or "no answer") if n["type"] == "dns" else (n["protocol"] or "")
            add(f"| #{n['event_id']} | {md(n['ts'])} | {md(n['process'])} PID {n['pid']} | {n['type']} | "
                f"{code(n['target'])} | {md(result)} |")
    else:
        add("No DNS query or connection by the sample's tree was recorded.")
    if net["fake_internet"]["requests"]:
        add("\nRequests the fake internet answered for the sample's tree (nothing left the VM network):\n")
        add("| Event | Time (UTC) | Process | Type | Target | Sent | Got |\n|---|---|---|---|---|---|---|")
        for q in net["fake_internet"]["requests"]:
            add(f"| #{q['event_id']} | {md(q['ts'])} | {md(q['process'])} PID {q['pid']} | {q['type']} | "
                f"{code(q['target'])} | {md(q['sent'])} | {md(q['got'])} |")
        for q in net["fake_internet"]["requests"]:
            if q["excerpt"]:
                add(f"\nStart of what #{q['event_id']} sent:\n\n```text\n"
                    + q["excerpt"][:1000].replace("`", "'") + "\n```")
    if net["fake_internet"]["other_requests"]:
        add("\nFake-internet requests not attributed to the sample: " + "; ".join(
            f"{md(name)}: {count}" for name, count in net["fake_internet"]["other_requests"].items()) + ".")
    if net["others"]:
        add("\nNot attributed to the sample: " + "; ".join(
            f"{md(rules.base_name(o['image']))} PID {o['pid']} ({o['dns']} DNS, {o['connections']} connections)"
            for o in net["others"]) + ".")

    add("\n## Timeline of the sample's tree\n")
    add("| Event | Time (UTC) | Process | Relationship | What |\n|---|---|---|---|---|")
    for row in r["timeline"][:TIMELINE_LIMIT]:
        who = row["actor"]
        relation = who["relationship"] + (f" by #{who['link_event']}" if who["link_event"] else "")
        add(f"| {row['ref']} | {md(row['ts'])} | {md(who['name'] or row['process'])} "
            f"{who['pid'] if who['pid'] is not None else ''} | {relation} | {md(row['what'])} |")
    if len(r["timeline"]) > TIMELINE_LIMIT:
        add(f"\nFirst {TIMELINE_LIMIT} of {len(r['timeline'])} rows; report.json has them all.")

    add("\n## Versions, as recorded during the run\n")
    add("| | |\n|---|---|")
    out += [f"| {label} | {code(value)} |" for label, value in version_rows(r)]

    rp = r["reset_proof"]
    add("\n## VM reset (proof of a clean start)\n")
    add("| Time (UTC) | Step | Details |\n|---|---|---|")
    for step in rp["steps"]:
        d = step["detail"]
        keys = ("state", "current_snapshot", "current_snapshot_uuid", "seconds", "pid", "reason", "error",
                "computer", "elapsed_s", "headless")
        detail = md(", ".join(f"{k}={d[k]}" for k in keys if k in d and d[k] is not None))
        add(f"| {md(step['ts'])} | {step['step']} | {detail} |")
    if rp["previous_analysis"]:
        same = {True: "identical", False: "DIFFERENT", None: "not comparable"}[rp["same_folder_as_previous"]]
        add(f"\nTest folder listing compared with analysis {rp['previous_analysis']}: **{same}** "
            f"(`{rp['previous_baseline_sha256']}`).")

    add(f"\n---\nBuilt from {r['event_count']} stored events. Rebuild with "
        f"`python report.py {a['id']}`; the result is the same.")
    return "\n".join(out) + "\n"


def report_folder(db, analysis_id):
    """Reports live next to the database they come from: data/reports/<id> for the real one."""
    base = config.DATA if db.path == ":memory:" else Path(db.path).resolve().parent
    return base / "reports" / str(analysis_id)


def write(db, analysis_id, folder=None):
    folder = folder or report_folder(db, analysis_id)
    folder.mkdir(parents=True, exist_ok=True)
    r = build(db, analysis_id)
    # backslashreplace: half a Unicode pair in a file name must not stop the report.
    for name, text in (("report.json", json.dumps(r, indent=1, ensure_ascii=False)), ("report.md", markdown(r)),
                       ("report.html", report_html.page(r))):
        (folder / name).write_text(text, encoding="utf-8", errors="backslashreplace")
    return {"json": folder / "report.json", "markdown": folder / "report.md", "html": folder / "report.html"}


def main():
    parser = argparse.ArgumentParser(description="Rebuild an analysis report from the database")
    parser.add_argument("analysis_id", type=int)
    parser.add_argument("--db", default=str(config.DB_FILE))
    args = parser.parse_args()
    try:
        paths = write(Database(args.db), args.analysis_id)
    except KeyError as error:
        sys.exit(str(error))
    print(paths["markdown"])


if __name__ == "__main__":
    main()
