"""The report as a short story in plain words: what the program did, in order, and what it touched.

report.build adds it as report["story"]; the dashboard's result page shows it first.
Every rule needs a line in PLAIN (test_story.py checks that).
"""

import rules

AREAS = [("files", "Files"), ("startup", "Starts by itself"), ("safety", "Windows safety"),
         ("secrets", "Passwords and accounts"), ("internet", "Internet"), ("hiding", "Hiding and spreading")]

# rule id: (area, what it did, as in "It ...", why that matters)
PLAIN = {
    "mass_rename": ("files", "renamed many files", "Ransomware does this when it locks files."),
    "mass_rename_same_ext": ("files", "renamed many files but kept their type", "Photo and document organizers do this too."),
    "mass_delete": ("files", "deleted many files", "Harmless programs do not remove files they did not make."),
    "mass_modify": ("files", "rewrote many files", "Ransomware does this when it scrambles the contents."),
    "several_changed": ("files", "renamed or deleted several files", "These files were there before it started, so they were not its own."),
    "ransom_note": ("files", "left a note that looks like a ransom demand", "Ransomware leaves one to ask for money."),
    "folder_changes": ("files", "changed a few files", "Normal programs do this too."),
    "user_files": ("files", "deleted the user's own documents", "It had not made these files itself."),
    "disk_wipe": ("files", "tried to erase a whole drive", "Everything on that drive would be lost."),
    "run_key": ("startup", "set itself to start at every login", "Some normal apps do this. Malware does it to stay on the PC."),
    "startup_folder": ("startup", "put a file in the Startup folder", "It would run again at every login."),
    "scheduled_task": ("startup", "created a scheduled task", "Windows would start it again later, without asking."),
    "service_install": ("startup", "installed a Windows service", "It would start again with every restart."),
    "hijack": ("startup", "changed which programs Windows starts", "Its own program would run in place of a real one."),
    "shadow_delete": ("safety", "attacked the Windows backups or repair tools", "Files could then not be restored."),
    "defender": ("safety", "weakened Microsoft Defender", "Malware does this so that it is not found."),
    "security_off": ("safety", "switched off a Windows protection", "The PC would be open to more attacks."),
    "tampering": ("safety", "tried to stop Fennec's monitoring", "Only a program with something to hide does this."),
    "agent_read": ("safety", "looked into Fennec's monitoring program", "Tools that list all programs do this too."),
    "trust_change": ("safety", "made Windows trust a new certificate", "It could then read or fake secure connections."),
    "process_flood": ("safety", "started a very large number of programs", "This can freeze the PC."),
    "forced_shutdown": ("safety", "told Windows to shut down", "Unsaved work would be lost."),
    "credential_theft": ("secrets", "copied saved passwords", "Someone could sign in to the user's accounts."),
    "wifi_passwords": ("secrets", "read the saved Wi-Fi passwords", "Few programs need them."),
    "new_account": ("secrets", "added a Windows user or administrator", "Someone could use that account to come back."),
    "recon": ("secrets", "collected many details about the PC and its users", "Attackers do this before they choose what to do next."),
    "network": ("internet", "tried to reach the internet", "Normal programs do this too."),
    "download": ("internet", "downloaded a program", "Installers do this. So does malware, to bring in its next part."),
    "run_download": ("internet", "downloaded a program and started it", "This is how malware brings in its next part."),
    "upload": ("internet", "sent data to a server", "It may be sending information away."),
    "exfil": ("internet", "sent files to a server", "The files were stolen, not only read."),
    "browser_hijack": ("internet", "changed the browser's settings", "It could follow or change what the user sees online."),
    "site_redirect": ("internet", "changed where website names lead", "A real address could open a fake site."),
    "miner": ("internet", "tried to mine cryptocurrency", "It uses the PC to earn money for someone else."),
    "injection": ("hiding", "put its code inside another program", "Its actions then look like that program's."),
    "masquerade": ("hiding", "used the name of a Windows program", "It is made to look like a part of Windows."),
    "disguised_file": ("hiding", "made a program that looks like a document", "Someone would open it by mistake."),
    "hidden_script": ("hiding", "ran a hidden or downloaded script", "This keeps its commands out of sight."),
    "exe_dropped": ("hiding", "saved another program in a hidden folder", "Installers do this. So does malware."),
    "self_copy": ("hiding", "copied itself to several folders", "Deleting one copy would not remove it."),
    "self_delete": ("hiding", "tried to delete itself", "This removes the evidence."),
    "drive_spread": ("hiding", "tried to spread to other drives", "It could move to another PC on a USB stick."),
    "vm_check": ("hiding", "checked if it runs in a virtual machine", "It may behave well here and badly on a real PC."),
    "shell": (None, "started a command window", "Normal programs do this too."),
}

ADVICE = {
    "malicious": "Do not open this file on your PC. Delete it.",
    "suspicious": "Do not open it unless you know who made it and why it does this.",
    "clean": "That is a good sign, not a guarantee: it covers this run only.",
    "inconclusive": "Treat this file as unknown. Fix the points below, then scan it again.",
}
EXAMPLES = 50  # per step; the tabs and downloads have the rest
FILE_RULES = {"mass_rename": {"renamed"}, "mass_rename_same_ext": {"renamed"}, "mass_delete": {"removed", "renamed"}, "mass_modify": {"modified"},
              "several_changed": {"removed", "renamed"}}


def short(text, limit=300):
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[:limit] + "…"


def file_name(path):
    """The name with its capitals, unlike rules.base_name."""
    return (path or "?").replace("/", "\\").rsplit("\\", 1)[-1]


def example(event):
    """One piece of evidence: {"id", "text"}, and "to" when a file got a new name."""
    d = event.get("data") or {}
    name = file_name
    match event["kind"]:
        case "process_start":
            text = d.get("command_line") or event["image"]
        case "fs_change" if d.get("action") == "renamed":
            return {"id": event["id"], "text": short(name(d.get("old_path"))), "to": short(name(d.get("path")))}
        case "fs_change":
            word = {"added": "new", "removed": "deleted", "modified": "changed"}.get(d.get("action"), d.get("action"))
            text = f"{name(d.get('path'))} ({word})"
        case "file_delete":
            text = f"{d.get('path')} (deleted)"
        case "file_create" | "file_access":
            text = d.get("path")
        case "reg_key" | "reg_value":
            text = f"{d.get('key')}" + (f" = {d['value']}" if d.get("value") else "")
        case "dns_query":
            text = f"{d.get('query')}" + (" (no answer)" if str(d.get("status")) == rules.DNS_TIMEOUT else "")
        case "net_connect":
            text = f"{d.get('dst_host') or d.get('dst_ip')}:{d.get('dst_port')}"
        case "fake_http":
            text = f"{d.get('host')}{d.get('path')}"
        case "fake_tls" | "fake_tcp":
            text = d.get("sni") or f"port {d.get('port')}"
        case "remote_thread":
            text = name(d.get("target_image"))
        case _:
            text = name(event["image"])
    return {"id": event["id"], "text": short(text)}


def evidence(ids, by_id):
    """Examples without repeats. The folder's own record is clearer than the audit events behind it."""
    events = [by_id[i] for i in ids if i in by_id]
    changes = [e for e in events if e["kind"] == "fs_change"]
    seen, result = set(), []
    for event in changes or events:
        item = example(event)
        key = (item["text"], item.get("to"))
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


def sentence(parts):
    parts = list(parts)
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def build(verdict, analysis, engine, findings, tree, by_id, run, limits):
    """The story of one analysis.

    limits: plain sentences about what could not be seen, or why the run is incomplete.
    """
    start_event = engine.sample_event or (by_id.get(tree[0]["start_event"]) if tree else None)
    zero = rules.when(start_event) if start_event else None

    def after(event):
        moment = rules.when(event) if event else None
        return max(0.0, round((moment - zero).total_seconds(), 1)) if moment and zero else None

    steps = []
    for finding in findings:
        rule_id = finding["rule"]
        if rule_id == "shell":
            continue  # "started other programs" below says it with the names
        area, did, why = PLAIN[rule_id]
        ids = [i for i in finding["event_ids"] if i in by_id]
        items = evidence(ids, by_id)
        first = min((by_id[i] for i in ids), key=lambda e: (e["ts"] or "", e["id"]), default=None)
        step = {"rule": rule_id, "area": area, "severity": finding["severity"], "title": did[:1].upper() + did[1:],
                "why": why, "after_s": after(first), "by": finding["processes"], "pids": finding["pids"],
                "examples": items[:EXAMPLES], "count": len(items), "files": None}
        if rule_id in FILE_RULES and engine.baseline:
            groups = engine._originals("sample")
            touched = set().union(*(groups[action] for action in FILE_RULES[rule_id]))
            step["files"] = {"touched": len(touched), "total": len(engine.baseline)}
        steps.append((step["after_s"] or 0, first["id"] if first else 0, step))

    # Only programs no step shows yet. Windows starts conhost.exe for every program with a text window.
    told = {x["id"] for _, _, step in steps for x in step["examples"]}
    children = [p for p in tree if p is not tree[0] and p["start_event"] not in told
                and (p["name"] or "").lower() != "conhost.exe"]
    if children:
        first = by_id.get(children[0]["start_event"])
        steps.append((after(first) or 0, children[0]["start_event"] or 0, {
            "rule": None, "area": None, "severity": rules.INFO, "why": "Normal programs do this too.",
            "title": "Started another program" if len(children) == 1 else f"Started {len(children)} other programs",
            "after_s": after(first), "by": [], "pids": [p["pid"] for p in children], "files": None,
            "examples": [{"id": p["start_event"], "text": short(p["command_line"] or p["image"])}
                         for p in children[:EXAMPLES]], "count": len(children)}))
    steps = [step for _, _, step in sorted(steps, key=lambda s: s[:2])]

    worst = {}
    for step in steps:
        area = step["area"]
        if area and (area not in worst or rules.SEVERITY_ORDER[step["severity"]] < rules.SEVERITY_ORDER[worst[area]["severity"]]):
            worst[area] = step
    ran = bool(engine.root)
    areas = [{"id": area, "label": label, "severity": worst[area]["severity"] if area in worst else None,
              "text": worst[area]["title"] if area in worst else "Nothing seen" if ran else "Not checked"}
             for area, label in AREAS]

    together = rules.combination(engine.matches)
    if any(f["severity"] == rules.HIGH for f in findings):
        together = None  # one finding is proof enough
    return {"headline": headline(verdict, findings, analysis, ran), "advice": ADVICE.get(verdict, ""),
            "areas": areas, "steps": steps, "limits": limits if ran else [], "together": together,
            "started": ran, "ended": {"by_itself": analysis.get("end_reason") == "finished",
                                      "after_s": run.get("elapsed_s")}}


def headline(verdict, findings, analysis, ran):
    if not ran:
        return "The program never started, so nothing can be said about it."
    serious = [PLAIN[f["rule"]][1] for f in findings if f["severity"] != rules.INFO]
    if serious:  # findings come worst first
        more = len(serious) - 3
        if more > 0:
            serious = serious[:3] + [f"did {more} more suspicious thing{'s' if more > 1 else ''}"]
        return f"This program {sentence(serious)}."
    if verdict == "inconclusive":
        return "Nothing harmful was seen, but Fennec could not see everything."
    return "This program ran, and nothing harmful was seen."
